#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Record an archive-level inventory of the pinned PostgreSQL runtime packages."""

import argparse
import hashlib
import io
import json
import re
import tarfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PIN_FILE = ROOT / "vendor/pg-embed-local/src/pg_fetch.rs"
INVENTORY = ROOT / "supply-chain/postgres-runtime.json"
MAVEN = "https://repo.maven.apache.org/maven2/io/zonky/test/postgres"
NOTICE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors)(?:$|[._-])", re.I)
NATIVE_NAME = re.compile(r"(?:\.dll|\.dylib|\.so(?:\.[0-9]+)*)$", re.I)


def pins():
    source = PIN_FILE.read_text(encoding="utf-8")
    versions = dict(re.findall(r'pub const (PG_V\d+): PostgresVersion = PostgresVersion\("([\d.]+)"\);', source))
    packages = []
    for major, platform, digest in re.findall(
        r'const (PG_V\d+)_([A-Z0-9_]+)_SHA256: &str\s*=\s*"([a-f0-9]{64})";', source
    ):
        platform = platform.lower().replace("_", "-")
        version = versions[major]
        artifact = f"embedded-postgres-binaries-{platform}"
        packages.append({
            "platform": platform, "version": version, "sha256": digest,
            "url": f"{MAVEN}/{artifact}/{version}/{artifact}-{version}.jar",
        })
    if not packages:
        raise ValueError("No PostgreSQL archive pins found")
    return sorted(packages, key=lambda package: (package["version"], package["platform"]))


def notice_names(names):
    return sorted(name for name in names if NOTICE_NAME.match(PurePosixPath(name).name))


def inspect_archive(package, data):
    if hashlib.sha256(data).hexdigest() != package["sha256"]:
        raise ValueError(f"Archive digest differs from source pin: {package['platform']}")
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        names = [entry.filename for entry in jar.infolist() if not entry.is_dir()]
        archives = [name for name in names if name.endswith((".txz", ".tar.xz"))]
        if len(archives) != 1:
            raise ValueError(f"Expected one nested tar archive: {package['platform']}")
        with jar.open(archives[0]) as compressed, tarfile.open(fileobj=compressed, mode="r|xz") as tar:
            payload = [entry.name for entry in tar if not entry.isdir()]
    return {
        **package,
        "jar_size": len(data),
        "jar_notices": notice_names(names),
        "tar_notices": notice_names(payload),
        "native_libraries": sorted(name for name in payload if NATIVE_NAME.search(name)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--check", action="store_true", help="Compare committed inventory with runtime pins")
    source.add_argument("--fetch", action="store_true", help="Download and inspect all pinned JARs")
    source.add_argument("--archive-dir", type=Path, help="Inspect locally cached JARs named as in their URLs")
    args = parser.parse_args()
    packages = pins()
    if args.check:
        records = json.loads(INVENTORY.read_text(encoding="utf-8"))
        actual_pins = [{key: record[key] for key in package} for record, package in zip(records, packages)]
        if len(records) != len(packages) or actual_pins != packages:
            raise SystemExit("PostgreSQL runtime inventory is stale; inspect the newly pinned archives")
        print(f"PostgreSQL runtime inventory matches {len(packages)} source pins")
        return
    records = []
    for package in packages:
        if args.fetch:
            with urllib.request.urlopen(package["url"], timeout=60) as response:
                data = response.read()
        else:
            filename = package["url"].rsplit("/", 1)[1]
            data = (args.archive_dir / filename).read_bytes()
        records.append(inspect_archive(package, data))
    INVENTORY.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    print(f"Recorded {len(records)} digest-verified PostgreSQL archives in {INVENTORY}")


if __name__ == "__main__":
    main()
