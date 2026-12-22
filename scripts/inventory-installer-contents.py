#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inspect locally built installer payloads without installing the application."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
NOTICE_NAME = re.compile(r"^(?:(?:licen[cs]e|copying|copyright|notice)(?:$|[._-])|third_party_)", re.I)
NATIVE_NAME = re.compile(r"(?:\.dll|\.dylib|\.node|\.so(?:\.[0-9]+)*)$", re.I)
# Listed rather than read from LICENSES/, so a file lost from the source is
# reported missing instead of silently no longer being expected.
GENERATED_NOTICES = frozenset({
    "THIRD_PARTY_COVERED_SOURCES.zip",
    "THIRD_PARTY_NOTICES.txt",
    "THIRD_PARTY_NOTICE_INVENTORY.json",
})
REQUIRED_NOTICES = GENERATED_NOTICES | {
    "LICENSE-APACHE-2.0",
    "LICENSE-OFL-1.1",
    "LICENSE-POSTGRESQL-15.16",
    "LICENSE-pg-embed-MIT",
    "LICENSE-ppv-lite86-MIT",
    "LICENSE-sigstore-root-signing-APACHE-2.0",
    "NOTICE-Olympus",
}
MSI_FILES = r"""
$ErrorActionPreference = 'Stop'
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($env:OLYMPUS_INVENTORY_MSI, 0))
$view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @('SELECT `FileName` FROM `File`'))
$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
$files = @(
    while ($record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)) {
        $name = $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1)
        ($name -split '\|')[-1]
    }
)
ConvertTo-Json -InputObject $files -Compress
"""


def command(arguments, **options):
    return subprocess.check_output(arguments, text=True, encoding="utf-8", errors="replace", timeout=180, **options)


def directory_entries(directory):
    return [path.relative_to(directory).as_posix() for path in directory.rglob("*") if not path.is_dir() or path.is_symlink()]


def tar_payload(archive):
    """Return member names and the digests of regular files named like required notices."""
    names, contents = [], {}
    for entry in archive:
        if entry.isdir():
            continue
        names.append(entry.name)
        name = PurePosixPath(entry.name).name
        if entry.isreg() and name in REQUIRED_NOTICES:
            contents.setdefault(name, set()).add(hashlib.file_digest(archive.extractfile(entry), "sha256").hexdigest())
    return names, contents


def directory_payload(directory):
    contents = {}
    for path in directory.rglob("*"):
        if path.name in REQUIRED_NOTICES and path.is_file() and not path.is_symlink():
            contents.setdefault(path.name, set()).add(hashlib.sha256(path.read_bytes()).hexdigest())
    return directory_entries(directory), contents


def read_payload(installer):
    """Return the method, payload names, and notice digests (None if contents are not readable here)."""
    if installer.name.endswith(".app.tar.gz"):
        with tarfile.open(installer, "r:gz") as archive:
            names, contents = tar_payload(archive)
            return "tar member paths", names, contents
    if installer.suffix == ".deb":
        with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(installer)], stdout=subprocess.PIPE) as process:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                names, contents = tar_payload(archive)
            if process.wait(timeout=180):
                raise ValueError("dpkg-deb could not read installer data")
        return "Debian data tar member paths", names, contents
    if installer.suffix == ".rpm":
        return "RPM file manifest", command(["rpm", "-qpl", str(installer)]).splitlines(), None
    if installer.suffix == ".msi":
        environment = {**os.environ, "OLYMPUS_INVENTORY_MSI": str(installer)}
        result = command(["pwsh", "-NoProfile", "-NonInteractive", "-Command", MSI_FILES], env=environment)
        return "MSI File table filenames", json.loads(result), None
    if installer.suffix == ".exe":
        seven_zip = shutil.which("7z") or Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "7-Zip/7z.exe"
        listing = command([str(seven_zip), "l", "-slt", str(installer)])
        _, separator, entries = listing.partition("----------")
        if not separator:
            raise ValueError("7-Zip did not produce a payload listing")
        names = [line[7:] for line in entries.splitlines() if line.startswith("Path = ")]
        return "NSIS archive member paths", names, None
    if installer.suffix == ".AppImage":
        with tempfile.TemporaryDirectory(prefix="olympus-appimage-") as temporary:
            command([str(installer), "--appimage-extract"], cwd=temporary)
            names, contents = directory_payload(Path(temporary) / "squashfs-root")
            return "AppImage extracted member paths", names, contents
    if installer.suffix == ".dmg":
        with tempfile.TemporaryDirectory(prefix="olympus-dmg-") as temporary:
            mountpoint = Path(temporary) / "volume"
            mountpoint.mkdir()
            command(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", str(mountpoint), str(installer)])
            try:
                names, contents = directory_payload(mountpoint)
                return "read-only DMG member paths", names, contents
            finally:
                command(["hdiutil", "detach", str(mountpoint)])
    raise ValueError(f"Unsupported installer format: {installer.name}")


def inventory_installer(installer, expected, source_digests):
    with installer.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    record = {"file": installer.name, "sha256": digest, "review": []}
    try:
        method, names, contents = read_payload(installer)
        if not names:
            raise ValueError("Installer payload listing was empty")
        paths = sorted({name.replace("\\", "/") for name in names})
        basenames = {PurePosixPath(name).name for name in paths}
        record.update({
            "inspection": method,
            "entries": len(paths),
            "notice_files": [name for name in paths if NOTICE_NAME.match(PurePosixPath(name).name)],
            "native_libraries": [name for name in paths if NATIVE_NAME.search(name)],
            "missing_expected_notice_filenames": sorted(expected - basenames),
        })
        if record["missing_expected_notice_filenames"]:
            record["review"].append("Expected notice resources missing from payload listing")
        if contents is None:
            record["notice_content"] = "unverified: this format is checked by filename only"
        else:
            altered = sorted(name for name in REQUIRED_NOTICES & expected & basenames
                             if source_digests.get(name) not in contents.get(name, set()))
            record["notice_content"] = "differs from source" if altered else "matches source"
            record["altered_notice_filenames"] = altered
            if altered:
                record["review"].append("Notice contents differ from the source files, or are not regular files")
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        record["review"].append(f"Payload inspection failed: {error}")
    return record


def dpkg_owners(listing):
    """Parse `dpkg-query -S` output, ignoring its diversion notices."""
    return sorted({
        owner for entry in listing.splitlines()
        if not entry.startswith(("diversion by ", "local diversion "))
        for owner in entry.split(": ", 1)[0].split(", ")
    })


def linkage_review(linkage):
    """List the gaps in the recorded Linux linkage evidence."""
    if "review" in linkage:
        return [linkage["review"]]
    if not linkage["libraries"]:
        return ["No dynamic libraries recorded"]
    review = [f"{library['review']}: {library.get('path') or library['linkage']}"
              for library in linkage["libraries"] if "review" in library]
    return review + [f"No copyright file found: {package['package']}"
                     for package in linkage["packages"] if not package["copyright_files"]]


def linux_linkage(binary):
    """Record the build host's dynamic library owners and copyright evidence."""
    listing = command(["ldd", str(binary)])
    libraries = []
    packages = {}
    for line in listing.splitlines():
        match = re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(", line)
        if not match:
            if "not found" in line:
                libraries.append({"linkage": line.strip(), "review": "Unresolved library"})
            continue
        path = Path(match.group(1))
        owners = []
        for candidate in dict.fromkeys((path, path.resolve())):
            try:
                matches = command(["dpkg-query", "-S", str(candidate)], stderr=subprocess.DEVNULL)
            except subprocess.CalledProcessError:
                continue
            owners = dpkg_owners(matches)
            if owners:
                break
        library = {"path": str(path), "packages": owners}
        if not owners:
            library["review"] = "No owning package found"
        libraries.append(library)
        for owner in owners:
            if owner in packages:
                continue
            fields = command(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}", owner]).split("\t")
            if len(fields) != 4:
                raise ValueError(f"Unexpected dpkg metadata for {owner}")
            info = dict(zip(("package", "version", "source_package", "source_version"), fields))
            copyright_files = [Path(name) for name in command(["dpkg-query", "-L", owner]).splitlines() if name.endswith("/copyright")]
            info["copyright_files"] = [
                {"path": str(file), "text": file.read_text(encoding="utf-8", errors="replace")}
                for file in copyright_files if file.is_file()
            ]
            packages[owner] = info
    return {"ldd": listing, "libraries": libraries, "packages": list(packages.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bundle-dir", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    bundle = args.bundle_dir or ROOT / "target" / args.target / "release/bundle"
    expected = REQUIRED_NOTICES | {file.name for file in (ROOT / "LICENSES").iterdir() if file.is_file()}
    installers = sorted(path.resolve() for path in bundle.glob("*/*") if path.is_file() and (
        path.name.endswith(".app.tar.gz") or path.suffix in {".exe", ".msi", ".deb", ".rpm", ".AppImage", ".dmg"}
    ))
    if not installers:
        raise SystemExit(f"No installers found in {bundle}")
    source_digests = {name: hashlib.sha256((ROOT / "LICENSES" / name).read_bytes()).hexdigest()
                      for name in REQUIRED_NOTICES if (ROOT / "LICENSES" / name).is_file()}
    records = [inventory_installer(path, expected, source_digests) for path in installers]
    report = {"target": args.target, "expected_notice_filenames": sorted(expected), "installers": records}
    linkage_items = []
    if args.target.endswith("linux-gnu"):
        try:
            report["linux_build_host_linkage"] = linux_linkage(bundle.parent / "olympus-desktop")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            report["linux_build_host_linkage"] = {"review": f"Dynamic linkage inspection failed: {error}"}
        linkage_items = linkage_review(report["linux_build_host_linkage"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    open_items = [record for record in records if record["review"]]
    print(f"Inspected {len(records)} installers; {len(open_items)} require review")
    for record in records:
        print(f"{record['file']}: notice contents {record.get('notice_content', 'not inspected')}")
    for record in open_items:
        print(f"{record['file']}: {record['review']}")
    if args.target.endswith("linux-gnu"):
        linkage = report["linux_build_host_linkage"]
        print(f"Linux linkage: {len(linkage.get('libraries', []))} libraries, "
              f"{len(linkage.get('packages', []))} packages; {len(linkage_items)} require review")
        for item in linkage_items:
            print(f"  {item}")
    if args.require_complete and (open_items or linkage_items):
        raise SystemExit("Installer payload inventory is incomplete")


if __name__ == "__main__":
    main()
