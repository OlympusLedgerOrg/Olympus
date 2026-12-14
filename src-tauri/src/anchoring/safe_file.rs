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
    pub(crate) file: u64,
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
    let (mut file, metadata) = open_validated_regular_file(path)?;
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
    Ok(SecretFileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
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
/// Refuses to overwrite (`create_new`). Unix creates mode `0600`
/// regardless of umask. Windows creates the file, restricts its DACL to
/// the current user before any secret byte is written, and verifies the
/// result through the same audit the loader uses; on any failure the
/// partial file is removed. The file is fsynced, and the parent
/// directory is fsynced where the platform supports it.
pub(crate) fn create_secret_file(path: &Path, bytes: &[u8]) -> Result<(), SafeOperatorFileError> {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let result = (|| -> Result<(), SafeOperatorFileError> {
        #[cfg(windows)]
        windows::restrict_to_current_user(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let metadata = file.metadata()?;
        validate_secret_handle(&file, &metadata)?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    use windows_sys::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, EqualSid, GetAce, GetLengthSid, GetTokenInformation, InitializeAcl,
        IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACE_HEADER, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{SafeOperatorFileError, SecretFileIdentity};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    /// Data/write/delete/control rights that must never be granted to a
    /// non-owner principal on a secret file.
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

    fn current_user_sid() -> Result<(Vec<usize>, *mut core::ffi::c_void), SafeOperatorFileError> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: writable out pointer; current-process pseudo-handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return Err(io_error("open process token"));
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

    fn io_error(what: &str) -> SafeOperatorFileError {
        SafeOperatorFileError::Io(std::io::Error::last_os_error()).with_context(what)
    }

    trait WithContext {
        fn with_context(self, what: &str) -> SafeOperatorFileError;
    }
    impl WithContext for SafeOperatorFileError {
        fn with_context(self, what: &str) -> SafeOperatorFileError {
            match self {
                SafeOperatorFileError::Io(error) => SafeOperatorFileError::Io(std::io::Error::new(
                    error.kind(),
                    format!("{what}: {error}"),
                )),
                other => other,
            }
        }
    }

    fn sid_is_trusted(
        sid: *mut core::ffi::c_void,
        owner: *mut core::ffi::c_void,
        current: *mut core::ffi::c_void,
    ) -> bool {
        // SAFETY: all SIDs come from OS-returned security structures that
        // outlive this call.
        unsafe {
            EqualSid(sid, owner) != 0
                || EqualSid(sid, current) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
    }

    pub(super) fn validate_secret_handle(
        file: &std::fs::File,
    ) -> Result<SecretFileIdentity, SafeOperatorFileError> {
        let handle: HANDLE = file.as_raw_handle().cast();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is the live file handle; info is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(io_error("inspect secret file handle"));
        }
        if info.nNumberOfLinks > 1 {
            return Err(SafeOperatorFileError::HardLinked);
        }

        let (_current_buffer, current_sid) = current_user_sid()?;
        let mut owner: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: out pointers are writable; descriptor is freed below.
        let status = unsafe {
            GetSecurityInfo(
                handle,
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
            return Err(io_error("read secret file security descriptor"));
        }
        let result = (|| {
            if owner.is_null() || !sid_is_trusted(owner, owner, current_sid) {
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
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                    continue;
                }
                // ACCESS_ALLOWED_ACE layout: ACE_HEADER, Mask u32, SidStart.
                // SAFETY: allow ACEs have this documented layout.
                let mask = unsafe { *(ace.cast::<u8>().add(4).cast::<u32>()) };
                if mask & SENSITIVE_ACCESS == 0 {
                    continue;
                }
                // SAFETY: SidStart follows header+mask in an allow ACE.
                let sid = unsafe { ace.cast::<u8>().add(8).cast::<core::ffi::c_void>() };
                if !sid_is_trusted(sid, owner, current_sid) {
                    return Err(SafeOperatorFileError::PermissionsTooBroad(
                        "DACL grants access beyond owner/SYSTEM/Administrators; \
                         restrict the file ACL to its owner"
                            .to_owned(),
                    ));
                }
            }
            Ok(SecretFileIdentity {
                volume: u64::from(info.dwVolumeSerialNumber),
                file: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            })
        })();
        // SAFETY: descriptor was allocated by GetSecurityInfo.
        unsafe { LocalFree(descriptor as HLOCAL) };
        result
    }

    pub(super) fn restrict_to_current_user(
        file: &std::fs::File,
    ) -> Result<(), SafeOperatorFileError> {
        let (_buffer, sid) = current_user_sid()?;
        // SAFETY: sid is a validated SID in the live token buffer.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let acl_len = std::mem::size_of::<ACL>() + 8 + sid_len;
        let mut acl_storage = vec![0_usize; acl_len.div_ceil(std::mem::size_of::<usize>())];
        let acl = acl_storage.as_mut_ptr().cast::<ACL>();
        // SAFETY: acl_storage is aligned and acl_len bytes; sid is valid.
        unsafe {
            if InitializeAcl(acl, acl_len as u32, 2) == 0 {
                return Err(io_error("initialise secret file ACL"));
            }
            // FILE_ALL_ACCESS for the owner only.
            if AddAccessAllowedAce(acl, 2, 0x001f_01ff, sid) == 0 {
                return Err(io_error("add owner ACE to secret file ACL"));
            }
        }
        // SAFETY: handle is the live file handle; acl outlives the call.
        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(io_error("restrict secret file ACL"));
        }
        Ok(())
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
        let path = directory.path().join("key");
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
        let path = directory.path().join("key");
        std::fs::write(&path, [7_u8; 128]).expect("write key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        let hard = directory.path().join("key-hard");
        std::fs::hard_link(&path, &hard).expect("hard link");
        assert!(matches!(
            read_secret_file_exact::<128>(&path),
            Err(SafeOperatorFileError::HardLinked)
        ));
        std::fs::remove_file(&hard).expect("remove hard link");

        let link = directory.path().join("key-link");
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
        let path = directory.path().join("key");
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
}
