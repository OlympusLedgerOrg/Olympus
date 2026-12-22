"""Console entry point: ``olympus-py``.

A small command surface for pipelines that live in Python. The full builder is
the Rust ``olympus`` CLI; this focuses on verifying proofs, hashing files, and
talking to a node.
"""

from __future__ import annotations

import argparse
import json
import sys

from .checkpoint_bundle import (
    InvalidBundle,
    MalformedBundle,
    parse_anchor_pin,
    parse_bundle_json,
    parse_witness_pin_json,
    verify_bundle,
)
from .binding import BindingError, parse_strict_json
from .client import OlympusClient, hash_file, scan
from .proof import verify_against_manifest
from .slh_dsa import OpenSSLVerificationError


def _verify(args: argparse.Namespace) -> int:
    """Record-proof verdicts mirror the Rust CLI (audit M9/L13).

    Exit 0 only for ``VALID`` against a pinned ``--expected-root`` (64
    lowercase hex, obtained out of band), naming the full root, dataset and
    version. A structurally consistent proof without a pin is ``UNANCHORED``
    (exit 3): the supplied manifest is unauthenticated. A pin that differs
    from the manifest root is ``INVALID root_mismatch`` (exit 1), as is any
    structural failure with or without a pin. A malformed pin is a usage
    error (exit 2) and never degrades into "no pin".
    """
    import re

    pin = args.expected_root
    if pin is not None and not re.fullmatch(r"[0-9a-f]{64}", pin):
        print(
            "ERROR: --expected-root must be 64 lowercase hex characters",
            file=sys.stderr,
        )
        return 2
    # Strict parse, never plain json.load: duplicate keys, NaN /
    # Infinity constants, non-finite floats and lone-surrogate
    # escapes are MALFORMED (exit 2) naming the defect, exactly as
    # the bundle and manifest-binding paths refuse them. Last-wins
    # parsing would verify against whichever value came last while
    # another runtime refuses the same bytes.
    try:
        with open(args.proof, "rb") as f:
            bundle = parse_strict_json(f.read(), "proof")
        with open(args.manifest, "rb") as f:
            manifest = parse_strict_json(f.read(), "manifest")
    except BindingError as e:
        print(f"MALFORMED: {e}", file=sys.stderr)
        return 2
    if not isinstance(bundle, dict) or not isinstance(manifest, dict):
        print("MALFORMED: proof and manifest must be JSON objects", file=sys.stderr)
        return 2
    verdict = verify_against_manifest(bundle, manifest)
    label = str(bundle.get("kind", "?")).upper()
    if not verdict.is_valid:
        print(f"INVALID {label}: {verdict.value}")
        return 1
    rel = "is committed in" if bundle.get("kind") == "inclusion" else "is absent from"
    record = f"{bundle.get('shard_id')}/{bundle.get('record_id')}"
    # `!r` escapes control characters: the name is the file's own text and must
    # not be able to print a verdict line of its own.
    dataset = f"dataset {manifest.get('dataset_id')!r} v{manifest.get('version')!r}"
    manifest_root = manifest.get("manifest_root")
    if pin is None:
        print(
            f"UNANCHORED {label}: {record} {rel} {dataset} "
            f"(manifest_root {manifest_root} is unauthenticated; pass "
            "--expected-root <64hex> pinned out of band to anchor it)"
        )
        return 3
    if pin != manifest_root:
        print(
            f"INVALID {label}: root_mismatch (expected-root {pin} != "
            f"manifest_root {manifest_root} for {dataset})"
        )
        return 1
    # The pin authenticates the root and nothing else in the manifest file, so
    # the dataset name and version are printed as what that file claims.
    print(
        f"VALID {label}: {record} {rel} anchored root {pin} "
        f"(manifest file claims {dataset}, not authenticated)"
    )
    return 0


def _read_bounded_utf8(path: str, limit: int) -> str:
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"file exceeds the {limit}-byte encoded limit")
    return data.decode("utf-8")


def _verify_checkpoint(args: argparse.Namespace) -> int:
    import re
    from pathlib import Path

    if not re.fullmatch(r"[0-9a-f]{128}", args.pq_public_key or ""):
        print(
            "ERROR: --pq-public-key must be 128 lowercase hexadecimal characters",
            file=sys.stderr,
        )
        return 2
    anchor_pin = None
    if args.anchor is not None:
        anchor_pin = parse_anchor_pin(args.anchor)
        if anchor_pin is None:
            print("ERROR: --anchor must be <size>:<64 lowercase hex>", file=sys.stderr)
            return 2
    if not Path(args.openssl).is_absolute():
        print("ERROR: --openssl must be an absolute path", file=sys.stderr)
        return 2
    witness_pin = None
    if args.witness_pin is not None:
        # Fail-closed: a malformed or empty pin file is exit 2, never
        # silently treated as no pin.
        try:
            witness_pin = parse_witness_pin_json(
                _read_bounded_utf8(args.witness_pin, 64 * 1024)
            )
        except (OSError, UnicodeDecodeError) as e:
            print(
                f"ERROR: cannot read witness pin {args.witness_pin}: {e}",
                file=sys.stderr,
            )
            return 2
        except MalformedBundle as e:
            print(f"ERROR: witness pin: {e}", file=sys.stderr)
            return 2
    try:
        text = _read_bounded_utf8(args.bundle, 2 * 1024 * 1024)
    except (OSError, UnicodeDecodeError) as e:
        print(f"ERROR: cannot read bundle {args.bundle}: {e}", file=sys.stderr)
        return 2
    try:
        result = verify_bundle(
            parse_bundle_json(text),
            bytes.fromhex(args.pq_public_key),
            anchor_pin,
            witness_pin=witness_pin,
            require_witness=args.require_witness,
            openssl=args.openssl,
        )
    except MalformedBundle as e:
        print(f"MALFORMED: {e}", file=sys.stderr)
        return 2
    except InvalidBundle as e:
        print(f"INVALID {e}", file=sys.stderr)
        return 1
    except OpenSSLVerificationError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    for line in result.lines:
        print(line)
    # 0 only for VALID / VALID_WITNESSED; UNANCHORED and
    # WITNESS_UNSATISFIED are both exit 3.
    return 0 if result.verdict in ("VALID", "VALID_WITNESSED") else 3


def _hash(args: argparse.Namespace) -> int:
    digest, size = hash_file(args.file)
    print(f"{digest}  {size}  {args.file}")
    return 0


def _scan(args: argparse.Namespace) -> int:
    index = scan(args.data, shard=args.shard, shard_from_subdir=args.shard_from_subdir)
    out = json.dumps(index, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(out)
        print(f"record index ({sum(len(s['records']) for s in index['shards'])} records) -> {args.out}", file=sys.stderr)
    else:
        print(out)
    return 0


def _fetch(args: argparse.Namespace) -> int:
    client = OlympusClient(args.server)
    print(json.dumps(client.fetch_proof(args.hash), indent=2))
    return 0


def _commit(args: argparse.Namespace) -> int:
    client = OlympusClient(args.server, api_key=args.api_key)
    print(json.dumps(client.commit(args.manifest, shard=args.shard), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="olympus-py", description="Olympus manifest client")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "verify",
        help="verify a record proof against a manifest (VALID exit 0 only "
        "with a pinned --expected-root; unpinned UNANCHORED exit 3; "
        "INVALID exit 1)",
    )
    p.add_argument("--proof", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument(
        "--expected-root",
        help="pinned manifest_root (64 lowercase hex) obtained out of band",
    )
    p.set_defaults(func=_verify)

    p = sub.add_parser(
        "verify-checkpoint",
        help="verify a checkpoint bundle (v9 only; anchored VALID or "
        "VALID_WITNESSED exit 0; UNANCHORED — including superseded "
        "v8/v7/v6 refused by name — or WITNESS_UNSATISFIED "
        "exit 3; INVALID exit 1; malformed exit 2)",
    )
    p.add_argument("--bundle", required=True)
    p.add_argument("--pq-public-key", required=True)
    p.add_argument("--anchor", help="pinned anchor <size>:<64 lowercase hex root>")
    p.add_argument(
        "--witness-pin",
        help='witness pin file: {"witnesses": ["<128 lowercase hex>", ...]}',
    )
    p.add_argument(
        "--require-witness",
        action="store_true",
        help="anchored but not witness-satisfied is WITNESS_UNSATISFIED (exit 3)",
    )
    p.add_argument(
        "--openssl",
        required=True,
        help="absolute path of a trusted OpenSSL 3.5+ executable",
    )
    p.set_defaults(func=_verify_checkpoint)

    p = sub.add_parser("hash", help="BLAKE3-hash a file")
    p.add_argument("file")
    p.set_defaults(func=_hash)

    p = sub.add_parser("scan", help="hash a directory into a record index")
    p.add_argument("--data", required=True)
    p.add_argument("--shard", default="files")
    p.add_argument("--shard-from-subdir", action="store_true")
    p.add_argument("--out")
    p.set_defaults(func=_scan)

    p = sub.add_parser("fetch", help="pull a committed blob's ledger proof")
    p.add_argument("--server", required=True)
    p.add_argument("--hash", required=True)
    p.set_defaults(func=_fetch)

    p = sub.add_parser("commit", help="POST a manifest to a node")
    p.add_argument("--manifest", required=True)
    p.add_argument("--server", required=True)
    p.add_argument("--shard", default="files")
    p.add_argument("--api-key")
    p.set_defaults(func=_commit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
