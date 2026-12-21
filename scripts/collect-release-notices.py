#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect target-specific source notices and covered Rust source archives."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOTICE_PATTERN = re.compile(
    r"^(licen[cs]e|copying|copyright|notice|authors|unlicense)(?:$|[._-])", re.I
)
CODE_SUFFIXES = {".rs", ".c", ".h", ".js", ".ts", ".py", ".sh", ".json"}
FIRST_PARTY = {"olympus-desktop", "olympus-crypto", "olympus-manifest", "olympus-canonical-wasm", "olympus-canonicalization-guest"}
NATIVE_COMPANIONS = {
    "@napi-rs/canvas-": "@napi-rs/canvas",
    "@tailwindcss/oxide-": "@tailwindcss/oxide",
    "@rolldown/binding-": "rolldown",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def command_json(arguments):
    return json.loads(subprocess.check_output(arguments, cwd=ROOT))


def notice_paths(directory, recursive=True):
    """Find license/notice files, including differently named files in LICENSES/."""
    paths = []
    for current, directories, files in os.walk(directory, followlinks=False):
        folder = Path(current)
        directories[:] = sorted(
            name for name in directories
            if name not in {".git", "node_modules", "target"}
            and not (folder / name).is_symlink()
            and (recursive or name.lower() in {"licenses", "licences"})
        )
        relative = folder.relative_to(directory)
        in_license_directory = any(part.lower() in {"licenses", "licences"} for part in relative.parts)
        for name in sorted(files):
            file = folder / name
            if file.is_symlink() or file.suffix.lower() in CODE_SUFFIXES:
                continue
            if in_license_directory or NOTICE_PATTERN.match(name):
                paths.append(file)
    return sorted(paths)


def reachable_cargo_packages(metadata, root_name):
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = next(p["id"] for p in packages.values() if p["name"] == root_name and p["source"] is None)
    visited = set()
    pending = [root]
    while pending:
        identity = pending.pop()
        if identity in visited:
            continue
        visited.add(identity)
        pending.extend(
            dep["pkg"] for dep in nodes[identity]["deps"]
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
        )
    return sorted((packages[identity] for identity in visited), key=lambda p: (p["name"], p["version"], p["id"]))


def pinned_notice(source, cache):
    url = source["url"]
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {
        "raw.githubusercontent.com", "gitlab.gnome.org"
    }:
        raise ValueError(f"Unapproved notice source: {url}")
    if url not in cache:
        with urllib.request.urlopen(url, timeout=30) as response:
            if response.geturl() != url:
                raise ValueError(f"Unexpected notice redirect: {url}")
            cache[url] = response.read(2 * 1024 * 1024 + 1)
    data = cache[url]
    if len(data) > 2 * 1024 * 1024 or sha256(data) != source["sha256"]:
        raise ValueError(f"Pinned notice digest mismatch: {url}")
    return data


def cargo_records(target, manifest, root_name, cache):
    arguments = ["cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path", manifest]
    if target is not None:
        arguments.extend(["--filter-platform", target])
    metadata = command_json(arguments)
    lockfile = Path(metadata["workspace_root"]) / "Cargo.lock"
    lock = tomllib.loads(lockfile.read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"], p.get("source")): p.get("checksum") for p in lock["package"]}
    sources = json.loads((ROOT / "scripts/third-party-notice-sources.json").read_text(encoding="utf-8"))
    fallbacks = {key: source for source in sources["sources"] for key in source["packages"]}
    for p in reachable_cargo_packages(metadata, root_name):
        name, version, origin = p["name"], p["version"], p.get("source")
        if origin is None and name in FIRST_PARTY:
            continue
        directory = Path(p["manifest_path"]).parent
        notices = [(file.relative_to(directory).as_posix(), file.read_bytes()) for file in notice_paths(directory)]
        if p.get("license_file"):
            explicit = (directory / p["license_file"]).resolve()
            if explicit.is_relative_to(directory.resolve()) and explicit.is_file():
                label = explicit.relative_to(directory.resolve()).as_posix()
                if label not in {existing for existing, _ in notices}:
                    notices.append((label, explicit.read_bytes()))

        if origin and origin.startswith("git+"):
            git_root = next((parent for parent in [directory, *directory.parents] if (parent / ".git").exists()), None)
            if git_root and git_root != directory:
                notices.extend(
                    (f"repository/{file.relative_to(git_root).as_posix()}", file.read_bytes())
                    for file in notice_paths(git_root, recursive=False)
                )

        review = []
        fallback = fallbacks.get(f"{name}@{version}")
        if not notices and fallback:
            vcs = json.loads((directory / ".cargo_vcs_info.json").read_text(encoding="utf-8"))
            if vcs.get("git", {}).get("sha1") != fallback["vcs_commit"]:
                raise ValueError(f"Published source commit differs from notice pin: {name}@{version}")
            notices = [(source["url"], pinned_notice(source, cache)) for source in fallback["files"]]
            if fallback.get("review_reason"):
                review.append(fallback["review_reason"])

        checksum = checksums.get((name, version, origin))
        source_archive = None
        license_expression = p.get("license") or ""
        record = {
            "ecosystem": "cargo", "name": name, "version": version,
            "license": license_expression, "source": origin or directory.relative_to(ROOT).as_posix(),
            "repository": p.get("repository"), "authors": p.get("authors", []),
            "graphs": [root_name], "review": review,
        }
        if checksum and origin and origin.startswith("registry+"):
            record["source_archive"] = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
            record["source_sha256"] = checksum
        if "MPL-" in license_expression or "LGPL-" in license_expression:
            if checksum and origin and origin.startswith("registry+"):
                source_archive = directory.parent.parent.parent / "cache" / directory.parent.name / f"{name}-{version}.crate"
                if not source_archive.is_file() or sha256(source_archive.read_bytes()) != checksum:
                    review.append("Covered source archive missing or differs from Cargo.lock")
                    source_archive = None
            else:
                review.append("Covered source archive requires collection")
        yield record, notices, source_archive


def npm_records():
    pnpm = shutil.which("pnpm.cmd" if os.name == "nt" else "pnpm")
    if not pnpm:
        raise ValueError("pnpm is required to inventory the installed frontend graph")
    graph = command_json([pnpm, "--dir", "app/public-ui", "list", "--prod", "--depth", "Infinity", "--json"])
    bom = command_json([pnpm, "--dir", "app/public-ui", "sbom", "--prod", "--lockfile-only", "--sbom-format", "cyclonedx"])
    locked = {}
    for component in bom["components"]:
        name = f"{component['group']}/{component['name']}" if component.get("group") else component["name"]
        distributions = [ref for ref in component.get("externalReferences", []) if ref["type"] == "distribution"]
        if len(distributions) != 1:
            raise ValueError(f"Expected a single locked distribution for {name}")
        locked[(name, component["version"])] = distributions[0]
    project = next(p for p in graph if p["name"] == "public-ui")
    entries = {}
    notice_cache = {}
    omitted = set()

    def visit(branch, manifest):
        for kind in ("dependencies", "optionalDependencies"):
            for name, dependency in branch.get(kind, {}).items():
                directory = Path(dependency.get("path", ""))
                if not dependency.get("path") or not directory.is_dir():
                    if kind == "optionalDependencies" or name in manifest.get("optionalDependencies", {}):
                        omitted.add((name, dependency.get("version")))
                        continue
                    raise ValueError(f"Required frontend package is not installed: {name}")
                package = json.loads((directory / "package.json").read_text(encoding="utf-8"))
                if package["version"] != dependency["version"]:
                    raise ValueError(f"Installed frontend version differs from lock graph: {name}")
                key = (package["name"], package["version"])
                resolved_directory = directory.resolve()
                if resolved_directory not in notice_cache:
                    notice_cache[resolved_directory] = [(file.relative_to(directory).as_posix(), file.read_bytes()) for file in notice_paths(directory)]
                notices = notice_cache[resolved_directory]
                if key in entries and entries[key][2] != notices:
                    raise ValueError(f"Conflicting installed package notices: {key}")
                entries[key] = (package, dependency.get("resolved"), notices)
                visit(dependency, package)

    visit(project, json.loads((ROOT / "app/public-ui/package.json").read_text(encoding="utf-8")))
    records = []
    for (name, version), (package, origin, notices) in sorted(entries.items()):
        review = []
        if not notices:
            parent_name = next((parent for prefix, parent in NATIVE_COMPANIONS.items() if name.startswith(prefix)), None)
            parent = entries.get((parent_name, version))
            if parent and package.get("repository") and package.get("repository") == parent[0].get("repository") and package.get("license") == parent[0].get("license"):
                notices = [(f"{parent_name}@{version}/{file}", data) for file, data in parent[2]]
                review.append("Companion native package: parent notice collected; verify embedded native dependency attribution")
        distribution = locked.get((name, version))
        if not distribution or origin != distribution["url"]:
            raise ValueError(f"Installed frontend package does not match locked distribution: {name}@{version}")
        hashes = distribution.get("hashes", [])
        if not any(hash_entry["alg"] == "SHA-512" for hash_entry in hashes):
            raise ValueError(f"No locked SHA-512 for {name}@{version}")
        expression = package.get("license")
        if isinstance(expression, str) and "MPL-" in expression:
            review.append("Verify whether MPL-covered code is shipped and arrange its corresponding source")
        records.append(({
            "ecosystem": "npm", "name": name, "version": version,
            "license": expression, "source": origin,
            "repository": package.get("repository"), "authors": package.get("author"),
            "distribution_hashes": hashes, "review": review,
        }, notices, None))
    return records, [{"name": name, "version": version} for name, version in sorted(omitted, key=lambda item: (item[0], item[1] or ""))]


def collect(target, output):
    output.mkdir(parents=True, exist_ok=True)
    frontend, omitted = npm_records()
    cache = {}
    # The guest ELF has a custom target. Use the guest lockfile's union graph,
    # rather than filtering on the desktop runner's platform.
    roots = [
        (target, "src-tauri/Cargo.toml", "olympus-desktop"),
        (None, "proofs/zkvm/canonicalization/guest/Cargo.toml", "olympus-canonicalization-guest"),
        ("wasm32-unknown-unknown", "crates/olympus-canonical-wasm/Cargo.toml", "olympus-canonical-wasm"),
    ]
    cargo = {}
    for platform, manifest, root_name in roots:
        for record, notices, archive in cargo_records(platform, manifest, root_name, cache):
            identity = (record["name"], record["version"], record["source"], record.get("source_sha256"))
            if identity in cargo:
                cargo[identity][0]["graphs"].append(root_name)
            else:
                cargo[identity] = (record, notices, archive)
    records = [*cargo.values(), *frontend]
    inventory = {"target": target, "packages": [], "uninstalled_optional_frontend": omitted}
    text_path = output / "THIRD_PARTY_NOTICES.txt"
    archive_path = output / "THIRD_PARTY_COVERED_SOURCES.zip"
    seen_notices = {}
    with text_path.open("w", encoding="utf-8", newline="\n") as text, zipfile.ZipFile(archive_path, "w") as archive:
        text.write(f"Olympus dependency notices for {target}\n"
                   "Cargo normal/build graphs for desktop, guest and canonical WASM, and installed frontend production graph.\n"
                   "See THIRD_PARTY_NOTICE_INVENTORY.json for sources and open review items.\n")
        for record, notices, source_archive in records:
            key = f"{record['ecosystem']}:{record['name']}@{record['version']}"
            record["notices"] = []
            if not record["license"]:
                record["review"].append("No declared license")
            if not notices:
                record["review"].append("No package-specific license or copyright text located")
            text.write(f"\n{'=' * 72}\n{key}\nDeclared license: {record['license']}\nSource: {record['source']}\n")
            for label, data in notices:
                try:
                    body = data.decode("utf-8")
                except UnicodeDecodeError:
                    record["review"].append(f"Non-UTF-8 notice requires inspection: {label}")
                    continue
                digest = sha256(data)
                record["notices"].append({"file": label, "sha256": digest})
                text.write(f"\n--- {label} ---\n")
                if digest in seen_notices:
                    text.write(f"Identical notice text: {seen_notices[digest]} (SHA-256 {digest})\n")
                else:
                    text.write(f"{body}\n")
                    seen_notices[digest] = f"{key}/{label}"
            if source_archive:
                name = source_archive.name
                data = source_archive.read_bytes()
                archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)
                record["bundled_covered_source"] = f"THIRD_PARTY_COVERED_SOURCES.zip/{name}"
            inventory["packages"].append(record)
    inventory_path = output / "THIRD_PARTY_NOTICE_INVENTORY.json"
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    unresolved = [p for p in inventory["packages"] if p["review"]]
    print(f"{target}: {len(records)} packages, {len(unresolved)} require review; evidence: {inventory_path}")
    for record in unresolved:
        print(f"  {record['ecosystem']}:{record['name']}@{record['version']}: {'; '.join(record['review'])}")
    return unresolved


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    unresolved = collect(args.target, args.output_dir)
    if args.require_complete and unresolved:
        raise SystemExit("Distribution notice review is incomplete")
