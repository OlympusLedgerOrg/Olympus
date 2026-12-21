#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate CycloneDX JSON and the SDK's actual resolved license inventory."""

import argparse
import json
import re
import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


# The current SDK runtime and optional HTTP dependency declarations. New
# expressions require explicit review; this check records metadata evidence.
PYTHON_LICENSES = {
    "Apache-2.0",
    "BSD-3-Clause",
    "CC0-1.0 OR Apache-2.0",
    "MIT",
    "MPL-2.0",
    "PSF-2.0",  # typing-extensions on the Python 3.9 leg
}


def validate_sbom(filename):
    raw = filename.read_text(encoding="utf-8")
    document = json.loads(raw)
    spec_version = document.get("specVersion")
    versions = {f"{v.value[0]}.{v.value[1]}": v for v in SchemaVersion}
    if spec_version not in versions:
        raise ValueError(f"{filename}: unsupported CycloneDX version {spec_version!r}")
    error = JsonStrictValidator(versions[spec_version]).validate_str(raw)
    if error is not None:
        raise ValueError(f"{filename}: schema validation failed: {str(error)[:500]}")
    return document


def package_identity(metadata):
    name = re.sub("[-_.]+", "-", metadata["name"]).lower()
    return name, metadata["version"]


def validate_python_resolution(bom, report):
    """Match a clean installed SDK environment against pip's actual install report."""
    if report.get("version") != "1" or not report.get("install"):
        raise ValueError("Expected a nonempty pip installation report v1")

    root = bom["metadata"]["component"]
    if package_identity(root)[0] != "olympus-manifest":
        raise ValueError("Python SBOM root must be olympus-manifest")

    resolved = {}
    for entry in report["install"]:
        metadata = entry["metadata"]
        identity = package_identity(metadata)
        if identity in resolved:
            raise ValueError(f"Duplicate Python resolution entry: {identity}")
        license_expression = metadata.get("license_expression") or metadata.get("license")
        if license_expression not in PYTHON_LICENSES:
            raise ValueError(f"{identity}: unresolved license declaration {license_expression!r}")
        resolved[identity] = license_expression

        download = entry["download_info"]
        if identity != package_identity(root):
            digest = download.get("archive_info", {}).get("hashes", {}).get("sha256", "")
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError(f"{identity}: missing resolved archive SHA-256")
        elif "dir_info" not in download or license_expression != "Apache-2.0":
            raise ValueError("Expected the local Apache-licensed SDK root")

    recorded = set()
    for component in [root, *bom.get("components", [])]:
        identity = package_identity(component)
        if identity in recorded:
            raise ValueError(f"Duplicate Python SBOM component: {identity}")
        if not component.get("licenses"):
            raise ValueError(f"{identity}: SBOM lacks license metadata")
        declarations = {
            choice.get("expression") or choice.get("license", {}).get("id")
            or choice.get("license", {}).get("name")
            for choice in component["licenses"]
        }
        if identity in resolved and resolved[identity] not in declarations:
            raise ValueError(f"{identity}: SBOM license differs from the install report")
        recorded.add(identity)

    if recorded != set(resolved):
        raise ValueError(
            f"Python SBOM differs from the install report: "
            f"missing {sorted(set(resolved) - recorded)}, extra {sorted(recorded - set(resolved))}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="CycloneDX JSON file or inventory directory")
    parser.add_argument("--python-report", type=Path, help="pip install report for one SDK SBOM")
    args = parser.parse_args()
    files = sorted(args.path.glob("*.cdx.json")) if args.path.is_dir() else [args.path]
    if not files or (args.python_report and len(files) != 1):
        parser.error("Expected SBOM files, or exactly one file with --python-report")

    for filename in files:
        document = validate_sbom(filename)
        if args.python_report:
            report = json.loads(args.python_report.read_text(encoding="utf-8"))
            validate_python_resolution(document, report)
        print(f"Validated {filename.name} (CycloneDX {document['specVersion']})")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
