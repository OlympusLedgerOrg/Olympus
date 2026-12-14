// SPDX-License-Identifier: Apache-2.0

//! Bounded reads for operator-provisioned trust material.
//!
//! These files are configuration inputs, not ordinary application data. Read
//! them through one already-validated handle so a size check cannot be raced
//! against a second path-based read, and reject links/reparse points and
//! non-regular files before parsing.

use std::io::Read as _;
use std::path::Path;

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SafeOperatorFileError {
    #[error("operator file path is a link or reparse point")]
    LinkedPath,
    #[error("operator file path is not a regular file")]
    NotRegularFile,
    #[error("operator file exceeds the {max_bytes}-byte limit")]
    TooLarge { max_bytes: usize },
    #[error("secret file must be exactly {expected} bytes")]
    WrongLength { expected: usize },
    #[error("secret file permissions are too broad: {0}")]
    PermissionsTooBroad(String),
    #[error("secret file has multiple hard links")]
    HardLinked,
    #[error("read operator file: {0}")]
    Io(#[from] std::io::Error),
}

/// Identity of the exact file object a secret was read from, for
/// cross-role distinctness checks. Never derived from the secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SecretFileIdentity {
    pub(crate) volume: u64,
    /// 128-bit file identifier (Windows FileIdInfo; Unix inode in the
    /// low 8 bytes, big-endian).
    pub(crate) file: [u8; 16],
}

fn open_validated_regular_file(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), SafeOperatorFileError> {
    let path_metadata = std::fs::symlink_metadata(path)?;
    if is_link_or_reparse_point(&path_metadata) {
        return Err(SafeOperatorFileError::LinkedPath);
    }
    if !path_metadata.is_file() {
        return Err(SafeOperatorFileError::NotRegularFile);
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let file = options.open(path).map_err(|error| {
        if is_link_open_error(&error) {
            SafeOperatorFileError::LinkedPath
        } else {
            SafeOperatorFileError::Io(error)
        }
    })?;

    // From here onward every property and byte comes from this exact handle,
    // so a path swap after this point cannot change what is validated/read.
    let metadata = file.metadata()?;
    if is_link_or_reparse_point(&metadata) {
        return Err(SafeOperatorFileError::LinkedPath);
    }
    if !metadata.is_file() {
        return Err(SafeOperatorFileError::NotRegularFile);
    }
    Ok((file, metadata))
}

pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SafeOperatorFileError> {
    let (file, metadata) = open_validated_regular_file(path)?;
    if metadata.len() > max_bytes as u64 {
        return Err(SafeOperatorFileError::TooLarge { max_bytes });
    }

    let mut bytes = Vec::with_capacity(
        usize::try_from(metadata.len())
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    let mut bounded = file.take(max_bytes as u64 + 1);
    bounded.read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(SafeOperatorFileError::TooLarge { max_bytes });
    }
    Ok(bytes)
}

/// Read an exact-length secret file through one validated handle.
///
/// Beyond the link/reparse and regular-file checks every operator file
/// gets, a secret file must additionally: have exactly `expected` bytes,
/// have a single hard link, and be accessible only to its owner — Unix
/// mode bits outside `0o700` refuse, the owner must be the effective
/// user, and on Windows the DACL must grant no data/write/delete access
/// to anyone but the owner, SYSTEM, and Administrators. Nothing is
/// auto-chmodded: a failing file is a named refusal with remediation in
/// the caller's error. Bytes are returned in a zeroizing buffer.
pub(crate) fn read_secret_file_exact<const N: usize>(
    path: &Path,
) -> Result<(Zeroizing<[u8; N]>, SecretFileIdentity), SafeOperatorFileError> {
    let (mut file, metadata) = open_secret_file(path)?;
    if metadata.len() != N as u64 {
        return Err(SafeOperatorFileError::WrongLength { expected: N });
    }
    let identity = validate_secret_handle(&file, &metadata)?;
    let mut bytes = Zeroizing::new([0u8; N]);
    file.read_exact(bytes.as_mut())?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(extra.as_mut())? != 0 {
        return Err(SafeOperatorFileError::WrongLength { expected: N });
    }
    Ok((bytes, identity))
}

#[cfg(unix)]
fn validate_secret_handle(
    _file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> Result<SecretFileIdentity, SafeOperatorFileError> {
    use std::os::unix::fs::MetadataExt as _;

    if metadata.nlink() > 1 {
        return Err(SafeOperatorFileError::HardLinked);
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(SafeOperatorFileError::PermissionsTooBroad(format!(
            "mode {mode:04o} grants group/other access; chmod 600 the file"
        )));
    }
    // SAFETY: geteuid has no preconditions or side effects.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(SafeOperatorFileError::PermissionsTooBroad(format!(
            "owned by uid {}, not the effective user {euid}; chown it to the operator account",
            metadata.uid()
        )));
    }
    let mut file = [0_u8; 16];
    file[8..].copy_from_slice(&metadata.ino().to_be_bytes());
    Ok(SecretFileIdentity {
        volume: metadata.dev(),
        file,
    })
}

#[cfg(windows)]
fn validate_secret_handle(
    file: &std::fs::File,
    _metadata: &std::fs::Metadata,
) -> Result<SecretFileIdentity, SafeOperatorFileError> {
    windows::validate_secret_handle(file)
}

#[cfg(not(any(unix, windows)))]
fn validate_secret_handle(
    _file: &std::fs::File,
    _metadata: &std::fs::Metadata,
) -> Result<SecretFileIdentity, SafeOperatorFileError> {
    Err(SafeOperatorFileError::PermissionsTooBroad(
        "secret-file permission validation is unsupported on this platform".to_owned(),
    ))
}

/// Create a new secret file owner-only and write `bytes` durably.
///
/// Refuses to overwrite (`create_new` semantics on every platform).
/// Every ancestor component is opened and held as a validated,
/// non-link directory handle before the final component is touched, so
/// an intermediate symlink/reparse point refuses and a path swap cannot
/// redirect the create. Unix creates mode `0600` regardless of umask
/// via `openat` on the parent handle. Windows applies a protected
/// owner-only DACL atomically in the `CreateFileW` security descriptor
/// — there is no inherited-permissions window. The handle is validated
/// through the loader audit before and after writing, the file is
/// fsynced, and the parent directory is synced where the platform
/// supports it; a parent-sync failure is an error, never silently
/// discarded. On any failure the partial file is removed only if its
/// file-object identity still matches the handle just created.
/// Returns the created file's identity for caller-side cleanup.
pub(crate) fn create_secret_file(
    path: &Path,
    bytes: &[u8],
) -> Result<SecretFileIdentity, SafeOperatorFileError> {
    use std::io::Write as _;

    let (mut file, guard) = create_secret_file_handle(path)?;
    let identity = match file_identity(&file) {
        Ok(identity) => identity,
        Err(error) => {
            // Identity unknown: the file was just created by us under
            // no-clobber, so remove by path through the held guard and
            // report both errors if cleanup also fails.
            drop(file);
            return Err(match guard.remove_created() {
                Ok(()) => error,
                Err(cleanup) => SafeOperatorFileError::Io(std::io::Error::new(
                    error_kind(&error),
                    format!(
                        "{error}; additionally failed to remove the partial secret file: {cleanup}"
                    ),
                )),
            });
        }
    };
    let result = (|| -> Result<(), SafeOperatorFileError> {
        let metadata = file.metadata()?;
        validate_secret_handle(&file, &metadata)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let metadata = file.metadata()?;
        validate_secret_handle(&file, &metadata)?;
        guard.sync_parent()?;
        Ok(())
    })();
    drop(file);
    match result {
        Ok(()) => Ok(identity),
        Err(error) => match guard.remove_if_identity(identity) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(SafeOperatorFileError::Io(std::io::Error::new(
                error_kind(&error),
                format!(
                    "{error}; additionally failed to remove the partial secret file: {cleanup}"
                ),
            ))),
        },
    }
}

fn error_kind(error: &SafeOperatorFileError) -> std::io::ErrorKind {
    match error {
        SafeOperatorFileError::Io(io) => io.kind(),
        _ => std::io::ErrorKind::InvalidData,
    }
}

/// Remove `path` only if it is still the exact file object `identity`
/// names. Used to clean up a just-generated key file that failed its
/// reload proof without ever deleting a substituted file.
pub(crate) fn remove_secret_file_if_identity(
    path: &Path,
    identity: SecretFileIdentity,
) -> Result<(), SafeOperatorFileError> {
    let guard = secret_parent_guard(path, true)?;
    guard.remove_if_identity(identity)
}

fn file_identity(file: &std::fs::File) -> Result<SecretFileIdentity, SafeOperatorFileError> {
    let metadata = file.metadata()?;
    validate_secret_handle(file, &metadata)
}

#[cfg(unix)]
mod unix_path {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path};

    use super::{SafeOperatorFileError, SecretFileIdentity};

    pub(super) struct ParentGuard {
        parent: std::fs::File,
        final_name: CString,
    }

    fn c_name(name: &std::ffi::OsStr) -> Result<CString, SafeOperatorFileError> {
        CString::new(name.as_bytes()).map_err(|_| {
            SafeOperatorFileError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "secret file path component contains a NUL byte",
            ))
        })
    }

    fn open_dir_at(
        parent: &std::fs::File,
        name: &CString,
    ) -> Result<std::fs::File, SafeOperatorFileError> {
        // SAFETY: parent is a live directory fd; name is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            // Linux reports ENOTDIR (not ELOOP) for O_NOFOLLOW on a
            // symlink-to-directory, so classify by inspecting the
            // component itself through the held parent handle.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: parent fd live; name NUL-terminated; stat writable.
            let rc = unsafe {
                libc::fstatat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
                return Err(SafeOperatorFileError::LinkedPath);
            }
            if rc == 0 && stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(SafeOperatorFileError::NotRegularFile);
            }
            return Err(if error.raw_os_error() == Some(libc::ELOOP) {
                SafeOperatorFileError::LinkedPath
            } else {
                SafeOperatorFileError::Io(error)
            });
        }
        // SAFETY: openat returned a new owned fd.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    /// Walk every ancestor component through held directory handles.
    /// Intermediate symlinks refuse (`O_NOFOLLOW`); `..` is resolved by
    /// the kernel against the validated directory handle, never by
    /// string manipulation, so traversal cannot be redirected by a
    /// swapped component. This establishes traversal integrity, not
    /// containment: no root policy is imposed on the operator's path.
    pub(super) fn parent_guard(path: &Path) -> Result<ParentGuard, SafeOperatorFileError> {
        let mut components = path.components().peekable();
        let root = if path.is_absolute() {
            components.next(); // RootDir
            "/"
        } else {
            "."
        };
        let root_name = CString::new(root).expect("static path");
        // SAFETY: root_name is NUL-terminated; AT_FDCWD is the cwd.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                root_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(SafeOperatorFileError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: openat returned a new owned fd.
        let mut parent = unsafe { std::fs::File::from_raw_fd(fd) };
        loop {
            let Some(component) = components.next() else {
                return Err(SafeOperatorFileError::NotRegularFile);
            };
            let is_final = components.peek().is_none();
            match component {
                Component::CurDir => {
                    if is_final {
                        return Err(SafeOperatorFileError::NotRegularFile);
                    }
                }
                Component::ParentDir => {
                    if is_final {
                        return Err(SafeOperatorFileError::NotRegularFile);
                    }
                    let up = CString::new("..").expect("static path");
                    parent = open_dir_at(&parent, &up)?;
                }
                Component::Normal(name) => {
                    if is_final {
                        return Ok(ParentGuard {
                            parent,
                            final_name: c_name(name)?,
                        });
                    }
                    parent = open_dir_at(&parent, &c_name(name)?)?;
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(SafeOperatorFileError::NotRegularFile);
                }
            }
        }
    }

    impl ParentGuard {
        fn open_final(
            &self,
            flags: i32,
            mode: libc::mode_t,
        ) -> Result<std::fs::File, SafeOperatorFileError> {
            // SAFETY: parent is a live directory fd; final_name is
            // NUL-terminated; mode is consumed only with O_CREAT.
            let fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    self.final_name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    mode,
                )
            };
            if fd < 0 {
                let error = std::io::Error::last_os_error();
                return Err(if error.raw_os_error() == Some(libc::ELOOP) {
                    SafeOperatorFileError::LinkedPath
                } else {
                    SafeOperatorFileError::Io(error)
                });
            }
            // SAFETY: openat returned a new owned fd.
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        }

        pub(super) fn open_read(&self) -> Result<std::fs::File, SafeOperatorFileError> {
            self.open_final(libc::O_RDONLY, 0)
        }

        pub(super) fn create(&self) -> Result<std::fs::File, SafeOperatorFileError> {
            self.open_final(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)
        }

        pub(super) fn sync_parent(&self) -> Result<(), SafeOperatorFileError> {
            self.parent.sync_all().map_err(SafeOperatorFileError::Io)
        }

        pub(super) fn remove_created(&self) -> Result<(), SafeOperatorFileError> {
            // SAFETY: parent fd live; final_name NUL-terminated.
            let rc =
                unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.final_name.as_ptr(), 0) };
            if rc != 0 {
                return Err(SafeOperatorFileError::Io(std::io::Error::last_os_error()));
            }
            self.sync_parent()
        }

        pub(super) fn remove_if_identity(
            &self,
            identity: SecretFileIdentity,
        ) -> Result<(), SafeOperatorFileError> {
            // Identity check through the held parent handle, then unlink
            // through the same handle. A same-directory writer could in
            // principle swap the name between the check and the unlink;
            // that residual is documented — the check still refuses
            // every non-racing substitution, which is the failure mode
            // cleanup exists for.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: parent fd live; final_name NUL-terminated; stat writable.
            let rc = unsafe {
                libc::fstatat(
                    self.parent.as_raw_fd(),
                    self.final_name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(SafeOperatorFileError::Io(std::io::Error::last_os_error()));
            }
            let mut current_file = [0_u8; 16];
            current_file[8..].copy_from_slice(&(stat.st_ino as u64).to_be_bytes());
            if stat.st_dev as u64 != identity.volume || current_file != identity.file {
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "secret file identity changed; refusing to remove a substituted file"
                        .to_owned(),
                ));
            }
            // SAFETY: parent fd live; final_name NUL-terminated.
            let rc =
                unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.final_name.as_ptr(), 0) };
            if rc != 0 {
                return Err(SafeOperatorFileError::Io(std::io::Error::last_os_error()));
            }
            self.sync_parent()
        }
    }
}

#[cfg(unix)]
fn secret_parent_guard(
    path: &Path,
    _writable_parent: bool,
) -> Result<unix_path::ParentGuard, SafeOperatorFileError> {
    unix_path::parent_guard(path)
}

#[cfg(windows)]
fn secret_parent_guard(
    path: &Path,
    writable_parent: bool,
) -> Result<windows::ParentGuard, SafeOperatorFileError> {
    windows::parent_guard(path, writable_parent)
}

#[cfg(windows)]
fn open_secret_file(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), SafeOperatorFileError> {
    let guard = secret_parent_guard(path, false)?;
    let file = guard.open_read()?;
    let metadata = file.metadata()?;
    if is_link_or_reparse_point(&metadata) {
        return Err(SafeOperatorFileError::LinkedPath);
    }
    if !metadata.is_file() {
        return Err(SafeOperatorFileError::NotRegularFile);
    }
    Ok((file, metadata))
}

#[cfg(windows)]
fn create_secret_file_handle(
    path: &Path,
) -> Result<(std::fs::File, windows::ParentGuard), SafeOperatorFileError> {
    let guard = secret_parent_guard(path, true)?;
    let file = guard.create()?;
    Ok((file, guard))
}

#[cfg(unix)]
fn open_secret_file(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), SafeOperatorFileError> {
    let guard = secret_parent_guard(path, false)?;
    let file = guard.open_read()?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(SafeOperatorFileError::NotRegularFile);
    }
    Ok((file, metadata))
}

#[cfg(unix)]
fn create_secret_file_handle(
    path: &Path,
) -> Result<(std::fs::File, unix_path::ParentGuard), SafeOperatorFileError> {
    let guard = secret_parent_guard(path, true)?;
    let file = guard.create()?;
    Ok((file, guard))
}

#[cfg(not(any(unix, windows)))]
fn secret_parent_guard(
    _path: &Path,
    _writable_parent: bool,
) -> Result<UnsupportedGuard, SafeOperatorFileError> {
    Err(SafeOperatorFileError::PermissionsTooBroad(
        "secret-file path validation is unsupported on this platform".to_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
struct UnsupportedGuard;
#[cfg(not(any(unix, windows)))]
impl UnsupportedGuard {
    fn sync_parent(&self) -> Result<(), SafeOperatorFileError> {
        Err(SafeOperatorFileError::PermissionsTooBroad(
            "unsupported platform".to_owned(),
        ))
    }
    fn remove_created(&self) -> Result<(), SafeOperatorFileError> {
        Err(SafeOperatorFileError::PermissionsTooBroad(
            "unsupported platform".to_owned(),
        ))
    }
    fn remove_if_identity(
        &self,
        _identity: SecretFileIdentity,
    ) -> Result<(), SafeOperatorFileError> {
        Err(SafeOperatorFileError::PermissionsTooBroad(
            "unsupported platform".to_owned(),
        ))
    }
}

#[cfg(not(any(unix, windows)))]
fn open_secret_file(
    _path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), SafeOperatorFileError> {
    Err(SafeOperatorFileError::PermissionsTooBroad(
        "secret-file path validation is unsupported on this platform".to_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn create_secret_file_handle(
    _path: &Path,
) -> Result<(std::fs::File, UnsupportedGuard), SafeOperatorFileError> {
    Err(SafeOperatorFileError::PermissionsTooBroad(
        "secret-file path validation is unsupported on this platform".to_owned(),
    ))
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, Path, PathBuf};

    use windows_sys::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorControl,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidSid,
        IsWellKnownSid, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        SetSecurityDescriptorGroup, SetSecurityDescriptorOwner, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SE_DACL_DEFAULTED, SE_DACL_PRESENT,
        SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileDispositionInfo, FileIdInfo, FlushFileBuffers, GetFileInformationByHandle,
        GetFileInformationByHandleEx, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    use super::{SafeOperatorFileError, SecretFileIdentity};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const OWNER_ACCESS: u32 = 0x0000_0001
        | 0x0000_0002
        | 0x0000_0080
        | 0x0000_0100
        | DELETE_ACCESS
        | READ_CONTROL
        | 0x0004_0000
        | 0x0010_0000; // data, attrs, delete, read/write DAC, synchronize
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    /// Data/write/delete/control rights that must never be granted to a
    /// non-trusted principal on a secret file.
    const SENSITIVE_ACCESS: u32 = 0x0000_0001 // FILE_READ_DATA
        | 0x0000_0002 // FILE_WRITE_DATA
        | 0x0000_0004 // FILE_APPEND_DATA
        | 0x0000_0008 // FILE_READ_EA
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0020 // FILE_EXECUTE
        | 0x0000_0080 // FILE_READ_ATTRIBUTES
        | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x2000_0000 // GENERIC_EXECUTE
        | 0x4000_0000 // GENERIC_WRITE
        | 0x8000_0000; // GENERIC_READ

    fn io_error(what: &str) -> SafeOperatorFileError {
        let error = std::io::Error::last_os_error();
        SafeOperatorFileError::Io(std::io::Error::new(
            error.kind(),
            format!("{what}: {error}"),
        ))
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn current_user_sid() -> Result<(Vec<usize>, *mut core::ffi::c_void), SafeOperatorFileError> {
        let mut token: HANDLE = std::ptr::null_mut();
        // Effective identity first (thread impersonation token, the
        // Windows analogue of Unix euid), then the process token.
        // SAFETY: writable out pointer; current-thread pseudo-handle.
        let thread_ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) }
            != 0
            && !token.is_null();
        if !thread_ok {
            token = std::ptr::null_mut();
            // SAFETY: writable out pointer; current-process pseudo-handle.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
                || token.is_null()
            {
                return Err(io_error("open process token"));
            }
        }
        // SAFETY: OpenProcessToken returned a new owned kernel handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
        let mut required = 0_u32;
        // SAFETY: null buffer requests the required size.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle().cast(),
                TokenUser,
                std::ptr::null_mut(),
                0,
                &mut required,
            );
        }
        if (required as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io_error("size token user"));
        }
        let mut buffer = vec![0_usize; (required as usize).div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: aligned allocation large enough for TOKEN_USER + SID.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle().cast(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                required,
                &mut required,
            )
        } == 0
        {
            return Err(io_error("read token user"));
        }
        // SAFETY: buffer holds a validated TOKEN_USER from the call above.
        let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        if sid.is_null() {
            return Err(io_error("token user SID is null"));
        }
        Ok((buffer, sid))
    }

    /// Independent owner/principal allowlist: the current user, SYSTEM,
    /// or Administrators. The file's owner is never compared against
    /// itself — an unrelated owner is untrusted by construction.
    fn sid_is_trusted(sid: *mut core::ffi::c_void, current: *mut core::ffi::c_void) -> bool {
        if sid.is_null() {
            return false;
        }
        // SAFETY: both SIDs come from OS-returned structures that
        // outlive this call.
        unsafe {
            EqualSid(sid, current) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
    }

    /// Classify one DACL entry. Only ordinary allow/deny ACEs are
    /// supported; every other ACE type (object, callback/conditional,
    /// audit, …) fails closed rather than being skipped, because an
    /// unparsed entry could grant access this audit cannot see. A deny
    /// ACE grants nothing, so it is accepted without trusting its
    /// principal; an allow ACE granting sensitive access to an
    /// untrusted principal refuses even if a deny ACE also exists —
    /// the audit does not attempt effective-access evaluation.
    fn ace_verdict(ace_type: u8, mask: u32, principal_trusted: bool) -> Result<(), &'static str> {
        match ace_type {
            ACCESS_ALLOWED_ACE_TYPE => {
                if mask != 0 && !principal_trusted {
                    Err(
                        "DACL grants access beyond current user/SYSTEM/Administrators; \
                         restrict the file ACL to its owner",
                    )
                } else {
                    Ok(())
                }
            }
            ACCESS_DENIED_ACE_TYPE => Ok(()),
            _ => Err("DACL contains an unsupported ACE type; replace it with an \
                      ordinary owner-only allow ACE"),
        }
    }

    fn handle_info(
        file: &std::fs::File,
    ) -> Result<BY_HANDLE_FILE_INFORMATION, SafeOperatorFileError> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is live; info is writable.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) } == 0 {
            return Err(io_error("inspect secret file handle"));
        }
        Ok(info)
    }

    fn identity_of(file: &std::fs::File) -> Result<SecretFileIdentity, SafeOperatorFileError> {
        let mut id_info = FILE_ID_INFO::default();
        // SAFETY: file is live; id_info is writable and sized.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle().cast(),
                FileIdInfo,
                (&mut id_info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(io_error("read secret file identity"));
        }
        if id_info.FileId.Identifier == [0_u8; 16] {
            return Err(SafeOperatorFileError::PermissionsTooBroad(
                "filesystem returned a zero file identity; store the key on a                  local NTFS/ReFS volume"
                    .to_owned(),
            ));
        }
        Ok(SecretFileIdentity {
            volume: id_info.VolumeSerialNumber,
            file: id_info.FileId.Identifier,
        })
    }

    pub(super) fn validate_secret_handle(
        file: &std::fs::File,
    ) -> Result<SecretFileIdentity, SafeOperatorFileError> {
        let info = handle_info(file)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SafeOperatorFileError::LinkedPath);
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(SafeOperatorFileError::NotRegularFile);
        }
        if info.nNumberOfLinks != 1 {
            return Err(SafeOperatorFileError::HardLinked);
        }

        let (_current_buffer, current_sid) = current_user_sid()?;
        let mut owner: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // The handle must carry READ_CONTROL for GetSecurityInfo; every
        // secret-file open in this module requests it explicitly.
        // SAFETY: out pointers are writable; descriptor is freed below.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 || descriptor.is_null() {
            if !descriptor.is_null() {
                // SAFETY: descriptor was allocated by GetSecurityInfo.
                unsafe { LocalFree(descriptor as HLOCAL) };
            }
            return Err(SafeOperatorFileError::Io(
                std::io::Error::from_raw_os_error(status as i32),
            ));
        }
        let result = (|| {
            if !sid_is_trusted(owner, current_sid) {
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "owned by an untrusted principal; take ownership with the operator account"
                        .to_owned(),
                ));
            }
            if dacl.is_null() {
                // A null DACL grants everyone full access.
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "null DACL grants everyone access; restrict the file ACL to its owner"
                        .to_owned(),
                ));
            }
            let mut control: u16 = 0;
            let mut revision: u32 = 0;
            // SAFETY: descriptor is live; out pointers writable.
            if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
            {
                return Err(io_error("read secret file descriptor control"));
            }
            if control & (SE_DACL_PRESENT) == 0
                || control & (SE_DACL_PROTECTED) == 0
                || control & (SE_DACL_DEFAULTED) != 0
            {
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "DACL is not present, protected, and explicit; restrict the \
                     file ACL to its owner with inheritance disabled"
                        .to_owned(),
                ));
            }
            let mut trusted_allow = false;
            // SAFETY: dacl points into the live security descriptor.
            let ace_count = unsafe { (*dacl).AceCount };
            for index in 0..u32::from(ace_count) {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: index < AceCount; ace is a writable out pointer.
                if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                    return Err(io_error("read secret file DACL entry"));
                }
                // SAFETY: ace points at an ACE inside the live descriptor.
                let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
                if header.AceSize < 8 || header.AceSize % 4 != 0 {
                    return Err(SafeOperatorFileError::PermissionsTooBroad(
                        "DACL entry is malformed; replace it with an ordinary \
                         owner-only allow ACE"
                            .to_owned(),
                    ));
                }
                // ACCESS_ALLOWED/DENIED_ACE layout: ACE_HEADER, Mask u32,
                // SidStart. Unsupported types are refused by ace_verdict
                // before their (different) layout is interpreted; the
                // mask/SID reads below are only used for allow/deny.
                // SAFETY: AceSize >= 8 covers header + mask.
                let mask = unsafe { *(ace.cast::<u8>().add(4).cast::<u32>()) };
                let trusted = if matches!(
                    header.AceType,
                    ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
                ) {
                    // SAFETY: SidStart follows header+mask in allow/deny ACEs.
                    let sid = unsafe { ace.cast::<u8>().add(8).cast::<core::ffi::c_void>() };
                    // SAFETY: sid points into the live descriptor; its
                    // length must fit inside this ACE.
                    // SAFETY: sid points into the live descriptor.
                    if unsafe { IsValidSid(sid) } == 0 {
                        return Err(SafeOperatorFileError::PermissionsTooBroad(
                            "DACL entry SID is invalid; replace it with an ordinary \
                             owner-only allow ACE"
                                .to_owned(),
                        ));
                    }
                    let sid_len = unsafe { GetLengthSid(sid) } as usize;
                    if sid_len > usize::from(header.AceSize) - 8 {
                        return Err(SafeOperatorFileError::PermissionsTooBroad(
                            "DACL entry SID overruns its ACE; replace it with an \
                             ordinary owner-only allow ACE"
                                .to_owned(),
                        ));
                    }
                    sid_is_trusted(sid, current_sid)
                } else {
                    false
                };
                ace_verdict(header.AceType, mask, trusted).map_err(|message| {
                    SafeOperatorFileError::PermissionsTooBroad(message.to_owned())
                })?;
                if header.AceType == ACCESS_ALLOWED_ACE_TYPE
                    && trusted
                    && mask & SENSITIVE_ACCESS != 0
                {
                    trusted_allow = true;
                }
            }
            if !trusted_allow {
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "DACL grants the operator no access; restrict the file ACL \
                     to its owner"
                        .to_owned(),
                ));
            }
            identity_of(file)
        })();
        // SAFETY: descriptor was allocated by GetSecurityInfo.
        unsafe { LocalFree(descriptor as HLOCAL) };
        result
    }

    /// Held ancestor directory handles plus the full final path.
    ///
    /// Every ancestor component is opened with
    /// `FILE_FLAG_OPEN_REPARSE_POINT` and share mode `FILE_SHARE_READ`
    /// only — no write/delete sharing — so a validated directory cannot
    /// be renamed or deleted out from under the guard, and an
    /// intermediate junction/symlink refuses instead of being followed.
    /// The final component is then opened by path while those handles
    /// are held. `..` components refuse: lexical resolution across a
    /// junction would change which directory is actually traversed, and
    /// Windows has no `openat` equivalent in the supported API surface
    /// to resolve them against a held handle.
    pub(super) struct ParentGuard {
        ancestors: Vec<std::fs::File>,
        path: PathBuf,
    }

    fn open_directory(path: &Path, writable: bool) -> Result<std::fs::File, SafeOperatorFileError> {
        let name = wide(path);
        let access = FILE_READ_ATTRIBUTES | READ_CONTROL | if writable { GENERIC_WRITE } else { 0 };
        // SAFETY: name is NUL-terminated; no security attributes (the
        // directory already exists); template handle is null.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io_error("open secret file ancestor directory"));
        }
        // SAFETY: CreateFileW returned a new owned handle.
        let file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
        let info = handle_info(&file)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SafeOperatorFileError::LinkedPath);
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(SafeOperatorFileError::NotRegularFile);
        }
        Ok(file)
    }

    fn validate_component_name(name: &std::ffi::OsStr) -> Result<(), SafeOperatorFileError> {
        let text = name.to_string_lossy();
        let stem = text.split('.').next().unwrap_or("");
        let reserved = matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON" | "PRN" | "AUX" | "NUL"
        ) || (stem.len() == 4
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
        if text.is_empty()
            || text.ends_with('.')
            || text.ends_with(' ')
            || text
                .chars()
                .any(|c| c.is_control() || "<>:|?*\"".contains(c))
            || reserved
        {
            return Err(SafeOperatorFileError::PermissionsTooBroad(format!(
                "secret file path component {text:?} is not a plain Windows file name"
            )));
        }
        Ok(())
    }

    pub(super) fn parent_guard(
        path: &Path,
        writable_parent: bool,
    ) -> Result<ParentGuard, SafeOperatorFileError> {
        let components: Vec<Component<'_>> = path.components().collect();
        for component in &components {
            if let Component::Normal(name) = component {
                validate_component_name(name)?;
            }
            if let Component::Prefix(prefix) = component {
                use std::path::Prefix;
                match prefix.kind() {
                    Prefix::Disk(_)
                    | Prefix::UNC(..)
                    | Prefix::VerbatimDisk(_)
                    | Prefix::VerbatimUNC(..) => {}
                    _ => {
                        return Err(SafeOperatorFileError::PermissionsTooBroad(
                            "secret file path prefix is unsupported on Windows; \
                             use a drive or UNC path"
                                .to_owned(),
                        ));
                    }
                }
            }
        }
        // Drive-relative paths (C:key) resolve against a per-drive
        // current directory this guard does not hold.
        if matches!(components.first(), Some(Component::Prefix(_)))
            && !matches!(components.get(1), Some(Component::RootDir))
        {
            return Err(SafeOperatorFileError::PermissionsTooBroad(
                "secret file path must be absolute on Windows".to_owned(),
            ));
        }
        let Some(Component::Normal(_)) = components.last() else {
            return Err(SafeOperatorFileError::NotRegularFile);
        };
        let mut prefixes: Vec<PathBuf> = Vec::new();
        let mut current = PathBuf::new();
        for component in &components[..components.len() - 1] {
            match component {
                Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                    current.push(component.as_os_str());
                    prefixes.push(current.clone());
                }
                Component::CurDir => {
                    if current.as_os_str().is_empty() {
                        current.push(".");
                        prefixes.push(current.clone());
                    }
                }
                Component::ParentDir => {
                    return Err(SafeOperatorFileError::PermissionsTooBroad(
                        "secret file path must not contain `..` on Windows; \
                         use the resolved absolute path"
                            .to_owned(),
                    ));
                }
            }
        }
        if prefixes.is_empty() {
            prefixes.push(PathBuf::from("."));
        }
        let last = prefixes.len() - 1;
        let mut ancestors = Vec::with_capacity(prefixes.len());
        for (index, prefix) in prefixes.iter().enumerate() {
            ancestors.push(open_directory(prefix, writable_parent && index == last)?);
        }
        Ok(ParentGuard {
            ancestors,
            path: path.to_path_buf(),
        })
    }

    impl ParentGuard {
        pub(super) fn open_read(&self) -> Result<std::fs::File, SafeOperatorFileError> {
            let name = wide(&self.path);
            // READ_CONTROL is required by the DACL audit; share-read
            // denies concurrent write/delete while the secret is read.
            // SAFETY: name is NUL-terminated; no template handle.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    FILE_SHARE_READ,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(io_error("open secret file"));
            }
            // SAFETY: CreateFileW returned a new owned handle.
            Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
        }

        /// Create the final component with its restrictive security
        /// descriptor applied atomically by `CreateFileW` — the file
        /// never exists with inherited permissions. The descriptor
        /// names the current user as owner and carries a protected
        /// DACL with a single FILE_ALL_ACCESS allow ACE for that user.
        pub(super) fn create(&self) -> Result<std::fs::File, SafeOperatorFileError> {
            let (_buffer, sid) = current_user_sid()?;
            // SAFETY: sid is a validated SID in the live token buffer.
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            let acl_len = std::mem::size_of::<ACL>() + 8 + sid_len;
            let mut acl_storage = vec![0_usize; acl_len.div_ceil(std::mem::size_of::<usize>())];
            let acl = acl_storage.as_mut_ptr().cast::<ACL>();
            // SECURITY_DESCRIPTOR is opaque; 64 bytes exceeds
            // SECURITY_DESCRIPTOR_MIN_LENGTH (40) on every Windows ABI.
            let mut descriptor_storage = vec![0_usize; 64 / std::mem::size_of::<usize>()];
            let descriptor = descriptor_storage.as_mut_ptr().cast::<core::ffi::c_void>();
            // SAFETY: storages are aligned, sized, and outlive the
            // CreateFileW call; sid is valid for the same span.
            unsafe {
                if InitializeAcl(acl, acl_len as u32, 2) == 0 {
                    return Err(io_error("initialise secret file ACL"));
                }
                if AddAccessAllowedAce(acl, 2, OWNER_ACCESS, sid) == 0 {
                    return Err(io_error("add owner ACE to secret file ACL"));
                }
                if InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) == 0 {
                    return Err(io_error("initialise secret file security descriptor"));
                }
                if SetSecurityDescriptorOwner(descriptor, sid, 0) == 0 {
                    return Err(io_error("set secret file owner"));
                }
                if SetSecurityDescriptorGroup(descriptor, sid, 0) == 0 {
                    return Err(io_error("set secret file group"));
                }
                if SetSecurityDescriptorDacl(descriptor, 1, acl, 0) == 0 {
                    return Err(io_error("set secret file DACL"));
                }
                if SetSecurityDescriptorControl(descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
                    == 0
                {
                    return Err(io_error("protect secret file DACL"));
                }
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let name = wide(&self.path);
            // CREATE_NEW is the no-clobber disposition. Share mode 0:
            // nobody else opens the file while it is being written.
            // READ_CONTROL lets the loader audit run on this handle.
            // SAFETY: name/attributes valid for the call; no template.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    0,
                    &attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(io_error("create secret file"));
            }
            // SAFETY: CreateFileW returned a new owned handle.
            Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
        }

        /// Flush the parent directory. The parent handle was opened
        /// with GENERIC_WRITE precisely so this is possible; a failure
        /// is returned, never discarded — durable creation is not
        /// claimed without it.
        pub(super) fn sync_parent(&self) -> Result<(), SafeOperatorFileError> {
            let parent = self
                .ancestors
                .last()
                .expect("parent guard always holds at least one ancestor");
            // SAFETY: parent is a live directory handle with write access.
            if unsafe { FlushFileBuffers(parent.as_raw_handle().cast()) } == 0 {
                return Err(io_error("flush secret file parent directory"));
            }
            Ok(())
        }

        pub(super) fn remove_created(&self) -> Result<(), SafeOperatorFileError> {
            // Just created by us under CREATE_NEW with share mode 0
            // until the handle dropped; delete by path under the held
            // ancestors.
            let name = wide(&self.path);
            // SAFETY: name is NUL-terminated.
            if unsafe { windows_sys::Win32::Storage::FileSystem::DeleteFileW(name.as_ptr()) } == 0 {
                return Err(io_error("remove partial secret file"));
            }
            self.sync_parent()
        }

        /// Delete only the exact file object `identity` names: open by
        /// path under the held ancestors, compare the handle's file
        /// identity, then mark that handle for deletion. The deletion
        /// binds to the opened object, not to the path string.
        pub(super) fn remove_if_identity(
            &self,
            identity: SecretFileIdentity,
        ) -> Result<(), SafeOperatorFileError> {
            let name = wide(&self.path);
            // DELETE access is required for the disposition call;
            // READ_CONTROL/FILE_READ_ATTRIBUTES for the identity read.
            // SAFETY: name is NUL-terminated; no template handle.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    DELETE_ACCESS | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    FILE_SHARE_READ,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(io_error("open secret file for identity-checked removal"));
            }
            // SAFETY: CreateFileW returned a new owned handle.
            let file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
            let info = handle_info(&file)?;
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(SafeOperatorFileError::LinkedPath);
            }
            if identity_of(&file)? != identity {
                return Err(SafeOperatorFileError::PermissionsTooBroad(
                    "secret file identity changed; refusing to remove a substituted file"
                        .to_owned(),
                ));
            }
            let delete_flag = [1_u8; 1];
            // SAFETY: file is live with DELETE access; delete_flag is
            // the one-byte FILE_DISPOSITION_INFO payload.
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle().cast(),
                    FileDispositionInfo,
                    delete_flag.as_ptr().cast(),
                    1,
                )
            } == 0
            {
                return Err(io_error("mark secret file for deletion"));
            }
            drop(file);
            self.sync_parent()
        }
    }

    #[cfg(test)]
    pub(super) mod test_support {
        use super::*;

        pub(crate) fn owner_allowlist_rejects_everyone() -> bool {
            use windows_sys::Win32::Security::{CreateWellKnownSid, WinWorldSid};
            let (_buffer, current) = current_user_sid().expect("current sid");
            let mut everyone = vec![0_usize; 16];
            let mut len = (everyone.len() * std::mem::size_of::<usize>()) as u32;
            // SAFETY: everyone is writable and sized for a SID.
            let ok = unsafe {
                CreateWellKnownSid(
                    WinWorldSid,
                    std::ptr::null_mut(),
                    everyone.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            assert!(ok != 0, "create Everyone SID");
            !sid_is_trusted(everyone.as_mut_ptr().cast(), current)
                && sid_is_trusted(current, current)
        }

        pub(crate) fn ace_classification() -> bool {
            // Broad allow to untrusted refuses; deny grants nothing;
            // object/callback allow types fail closed even when the
            // principal would be trusted.
            ace_verdict(ACCESS_ALLOWED_ACE_TYPE, GENERIC_READ, false).is_err()
                && ace_verdict(ACCESS_ALLOWED_ACE_TYPE, GENERIC_READ, true).is_ok()
                && ace_verdict(ACCESS_DENIED_ACE_TYPE, GENERIC_READ, false).is_ok()
                && ace_verdict(5, GENERIC_READ, true).is_err()
                && ace_verdict(9, GENERIC_READ, true).is_err()
                && ace_verdict(2, 0, true).is_err()
        }

        /// Replace a file's DACL with a null DACL (test fixture only).
        pub(crate) fn set_null_dacl(path: &Path) -> Result<(), SafeOperatorFileError> {
            use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            // SAFETY: file is live; null DACL with DACL info flag.
            let status = unsafe {
                SetSecurityInfo(
                    file.as_raw_handle().cast(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                return Err(io_error("set null DACL fixture"));
            }
            Ok(())
        }

        /// Grant Everyone read on a file (test fixture only).
        pub(crate) fn grant_everyone_read(path: &Path) -> Result<(), SafeOperatorFileError> {
            use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
            use windows_sys::Win32::Security::{CreateWellKnownSid, WinWorldSid};
            let mut everyone = vec![0_usize; 16];
            let mut len = (everyone.len() * std::mem::size_of::<usize>()) as u32;
            // SAFETY: everyone is writable and sized for a SID.
            if unsafe {
                CreateWellKnownSid(
                    WinWorldSid,
                    std::ptr::null_mut(),
                    everyone.as_mut_ptr().cast(),
                    &mut len,
                )
            } == 0
            {
                return Err(io_error("create Everyone SID fixture"));
            }
            let sid = everyone.as_mut_ptr().cast::<core::ffi::c_void>();
            // SAFETY: sid is a validated SID in the live buffer.
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            let acl_len = std::mem::size_of::<ACL>() + 8 + sid_len;
            let mut acl_storage = vec![0_usize; acl_len.div_ceil(std::mem::size_of::<usize>())];
            let acl = acl_storage.as_mut_ptr().cast::<ACL>();
            // SAFETY: acl_storage aligned/sized; sid valid.
            unsafe {
                if InitializeAcl(acl, acl_len as u32, 2) == 0
                    || AddAccessAllowedAce(acl, 2, GENERIC_READ, sid) == 0
                {
                    return Err(io_error("build broad ACL fixture"));
                }
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            // SAFETY: file live; acl outlives the call.
            let status = unsafe {
                SetSecurityInfo(
                    file.as_raw_handle().cast(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | 0x8000_0000, // PROTECTED_DACL_SECURITY_INFORMATION
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    acl,
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                return Err(io_error("set broad ACL fixture"));
            }
            Ok(())
        }
    }
}

fn is_link_or_reparse_point(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }

    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_no_follow(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;

    // Linux UAPI O_NOFOLLOW. Avoiding a libc dependency keeps this helper out
    // of the runtime dependency graph.
    const O_NOFOLLOW: i32 = 0x0002_0000;
    options.custom_flags(O_NOFOLLOW);
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn configure_no_follow(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;

    const O_NOFOLLOW: i32 = 0x0000_0100;
    options.custom_flags(O_NOFOLLOW);
}

#[cfg(windows)]
fn configure_no_follow(options: &mut std::fs::OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt as _;

    // Open the reparse point itself, if one is raced into place, so the
    // handle-metadata check rejects it rather than reading its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    windows
)))]
fn configure_no_follow(_options: &mut std::fs::OpenOptions) {}

fn is_link_open_error(_error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        // ELOOP is returned when O_NOFOLLOW encounters a symlink.
        if _error.raw_os_error() == Some(40) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn reads_exactly_bounded_regular_file() {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(b"trusted").expect("write");
        file.flush().expect("flush");
        assert_eq!(
            read_bounded_regular_file(file.path(), 7).expect("bounded read"),
            b"trusted"
        );
    }

    #[test]
    fn rejects_oversized_and_non_regular_inputs() {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(b"12345678").expect("write");
        file.flush().expect("flush");
        assert!(matches!(
            read_bounded_regular_file(file.path(), 7),
            Err(SafeOperatorFileError::TooLarge { max_bytes: 7 })
        ));

        let directory = tempfile::tempdir().expect("temp dir");
        assert!(matches!(
            read_bounded_regular_file(directory.path(), 7),
            Err(SafeOperatorFileError::NotRegularFile)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_without_reading_target() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp dir");
        let target = directory.path().join("target");
        let link = directory.path().join("link");
        std::fs::write(&target, b"secret").expect("target");
        symlink(&target, &link).expect("symlink");
        assert!(matches!(
            read_bounded_regular_file(&link, 64),
            Err(SafeOperatorFileError::LinkedPath)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_file_symlink_or_skips_when_creation_is_not_permitted() {
        use std::os::windows::fs::symlink_file;

        let directory = tempfile::tempdir().expect("temp dir");
        let target = directory.path().join("target");
        let link = directory.path().join("link");
        std::fs::write(&target, b"secret").expect("target");
        if symlink_file(&target, &link).is_err() {
            // Windows requires Developer Mode or SeCreateSymbolicLinkPrivilege
            // on older hosts. Reparse-point rejection is still compiled.
            return;
        }
        assert!(matches!(
            read_bounded_regular_file(&link, 64),
            Err(SafeOperatorFileError::LinkedPath)
        ));
    }
    #[cfg(unix)]
    #[test]
    fn secret_file_requires_owner_only_mode_and_exact_length() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("temp dir");
        // Canonicalise: macOS tempdirs sit under the /var symlink, and
        // secret paths refuse intermediate links by design.
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let path = base.join("key");
        std::fs::write(&path, [7_u8; 128]).expect("write key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(matches!(
            read_secret_file_exact::<128>(&path),
            Err(SafeOperatorFileError::PermissionsTooBroad(_))
        ));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        let (bytes, _identity) = read_secret_file_exact::<128>(&path).expect("0600 reads");
        assert_eq!(&bytes[..], &[7_u8; 128]);

        std::fs::write(&path, [7_u8; 127]).expect("short key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        assert!(matches!(
            read_secret_file_exact::<128>(&path),
            Err(SafeOperatorFileError::WrongLength { expected: 128 })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_rejects_hard_link_and_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let directory = tempfile::tempdir().expect("temp dir");
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let path = base.join("key");
        std::fs::write(&path, [7_u8; 128]).expect("write key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        let hard = base.join("key-hard");
        std::fs::hard_link(&path, &hard).expect("hard link");
        assert!(matches!(
            read_secret_file_exact::<128>(&path),
            Err(SafeOperatorFileError::HardLinked)
        ));
        std::fs::remove_file(&hard).expect("remove hard link");

        let link = base.join("key-link");
        symlink(&path, &link).expect("symlink");
        assert!(matches!(
            read_secret_file_exact::<128>(&link),
            Err(SafeOperatorFileError::LinkedPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn create_secret_file_is_0600_and_no_clobber() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("temp dir");
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let path = base.join("key");
        create_secret_file(&path, &[9_u8; 128]).expect("create");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            create_secret_file(&path, &[9_u8; 128]).is_err(),
            "no clobber"
        );
        let (bytes, _identity) = read_secret_file_exact::<128>(&path).expect("reads back");
        assert_eq!(&bytes[..], &[9_u8; 128]);
    }
    #[cfg(unix)]
    #[test]
    fn secret_path_rejects_intermediate_symlink_but_allows_parent_traversal() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let directory = tempfile::tempdir().expect("temp dir");
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let real = base.join("real");
        std::fs::create_dir(&real).expect("real dir");
        let path = real.join("key");
        std::fs::write(&path, [7_u8; 128]).expect("write key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let linked_dir = base.join("linked");
        symlink(&real, &linked_dir).expect("dir symlink");
        assert!(matches!(
            read_secret_file_exact::<128>(&linked_dir.join("key")),
            Err(SafeOperatorFileError::LinkedPath)
        ));
        assert!(
            create_secret_file(&linked_dir.join("new.key"), &[9_u8; 128]).is_err(),
            "create through an intermediate symlink must refuse"
        );
        // `..` resolved against held directory handles is legitimate.
        let traversed = real.join("..").join("real").join("key");
        let (bytes, _identity) =
            read_secret_file_exact::<128>(&traversed).expect("parent traversal reads");
        assert_eq!(&bytes[..], &[7_u8; 128]);
    }

    #[cfg(unix)]
    #[test]
    fn remove_secret_file_if_identity_refuses_substituted_file() {
        let directory = tempfile::tempdir().expect("temp dir");
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let path = base.join("key");
        let identity = create_secret_file(&path, &[9_u8; 128]).expect("create");
        std::fs::remove_file(&path).expect("remove original");
        std::fs::write(&path, [1_u8; 128]).expect("substitute");
        assert!(
            remove_secret_file_if_identity(&path, identity).is_err(),
            "identity mismatch must refuse removal"
        );
        assert!(path.exists(), "substituted file must survive cleanup");
        let (_bytes, current) = {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            read_secret_file_exact::<128>(&path).expect("read substitute")
        };
        remove_secret_file_if_identity(&path, current).expect("matching identity removes");
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_owner_allowlist_and_ace_classification() {
        assert!(super::windows::test_support::owner_allowlist_rejects_everyone());
        assert!(super::windows::test_support::ace_classification());
    }

    #[cfg(windows)]
    #[test]
    fn windows_secret_file_rejects_null_and_broad_dacl_and_hard_link() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("key");
        std::fs::write(&path, [7_u8; 128]).expect("write key");
        super::windows::test_support::set_null_dacl(&path).expect("null dacl fixture");
        assert!(matches!(
            read_secret_file_exact::<128>(&path),
            Err(SafeOperatorFileError::PermissionsTooBroad(_))
        ));

        let broad = directory.path().join("broad.key");
        std::fs::write(&broad, [7_u8; 128]).expect("write broad key");
        super::windows::test_support::grant_everyone_read(&broad).expect("broad acl fixture");
        assert!(matches!(
            read_secret_file_exact::<128>(&broad),
            Err(SafeOperatorFileError::PermissionsTooBroad(_))
        ));

        let created = directory.path().join("created.key");
        create_secret_file(&created, &[9_u8; 128]).expect("owner-only create");
        let hard = directory.path().join("created-hard.key");
        std::fs::hard_link(&created, &hard).expect("hard link");
        assert!(matches!(
            read_secret_file_exact::<128>(&created),
            Err(SafeOperatorFileError::HardLinked)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_create_secret_file_owner_only_no_clobber_and_identity_removal() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("key");
        let identity = create_secret_file(&path, &[9_u8; 128]).expect("create");
        assert!(
            create_secret_file(&path, &[9_u8; 128]).is_err(),
            "no clobber"
        );
        let (bytes, read_identity) = read_secret_file_exact::<128>(&path).expect("reads back");
        assert_eq!(&bytes[..], &[9_u8; 128]);
        assert_eq!(identity, read_identity);
        remove_secret_file_if_identity(&path, identity).expect("identity removal");
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_secret_path_rejects_parent_traversal_and_reparse_ancestor() {
        let directory = tempfile::tempdir().expect("temp dir");
        let real = directory.path().join("real");
        std::fs::create_dir(&real).expect("real dir");
        let traversed = real.join("..").join("real").join("key");
        assert!(matches!(
            read_secret_file_exact::<128>(&traversed),
            Err(SafeOperatorFileError::PermissionsTooBroad(_))
        ));
        // Junction/symlink ancestor: creation may need privilege; when
        // it succeeds the read through it must refuse as a link.
        let linked = directory.path().join("linked");
        if std::os::windows::fs::symlink_dir(&real, &linked).is_ok() {
            assert!(matches!(
                read_secret_file_exact::<128>(&linked.join("key")),
                Err(SafeOperatorFileError::LinkedPath)
            ));
            assert!(create_secret_file(&linked.join("new.key"), &[9_u8; 128]).is_err());
        }
    }
}
