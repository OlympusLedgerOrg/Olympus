#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that the actual SDK wheel carries its declared attribution files."""

import argparse
from pathlib import Path
from zipfile import ZipFile


def check_wheel(package, wheel):
    with ZipFile(wheel) as archive:
        for name in ("LICENSE", "NOTICE"):
            files = [
                entry for entry in archive.namelist()
                if entry.endswith(f".dist-info/licenses/{name}")
            ]
            if len(files) != 1:
                raise ValueError(f"{wheel.name}: expected one license resource {name}")
            source = (package / name).read_bytes().replace(b"\r\n", b"\n")
            packaged = archive.read(files[0]).replace(b"\r\n", b"\n")
            if source != packaged:
                raise ValueError(f"{wheel.name}: packaged {name} differs from its source")
    print(f"Verified {wheel.name} LICENSE and NOTICE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    check_wheel(args.package, args.wheel)
