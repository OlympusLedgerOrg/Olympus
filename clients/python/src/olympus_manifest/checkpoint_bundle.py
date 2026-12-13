# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Checkpoint bundle verification (schema v7, legacy v6): the Python leg
of the bundle verdicts the JS (``verifiers/javascript/verify.js``) and
Rust (``olympus_verifier::checkpoint_bundle``) verifiers implement
identically (Phase 3 PR-5, decisions D8 + §10).

VALID requires the caller's pinned SLH-DSA key, the caller's pinned
anchor (size + root), a carried consistency anchor exactly matching that
pin, and a proof folding from the pinned anchor to the signed root.
Cryptography that verifies without anchoring is UNANCHORED — including
every legacy v6 bundle, which carries no proof — never VALID. The
carried anchor is evidence, not trust. ``signed_at_unix`` is
signer-claimed time (Slice 3 H2); no verdict here shows the key was
authorised at that time.

Signature checks shell out to a trusted OpenSSL 3.5+ (SLH-DSA and
Ed25519); a backend failure raises
:class:`~olympus_manifest.slh_dsa.OpenSSLVerificationError`, never a
verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import checkpoint_v6 as v6
from . import snapshot_tree
from .slh_dsa import verify_ed25519

BUNDLE_SCHEMA_V7 = "olympus-checkpoint-bundle/v7"
BUNDLE_SCHEMA_V6 = "olympus-checkpoint-bundle/v6"
_SHARD_ID = re.compile(r"^[A-Za-z0-9:._-]{1,128}$")
_U64_MAX = (1 << 64) - 1


class MalformedBundle(ValueError):
    """The bundle cannot be checked at all (CLI exit 2)."""


class InvalidBundle(ValueError):
    """A check failed (CLI exit 1); the message carries the reason code."""


@dataclass(frozen=True)
class AnchorPin:
    size: int
    root: bytes


@dataclass(frozen=True)
class BundleVerdict:
    verdict: str  # "VALID" or "UNANCHORED"
    reason: str | None
    lines: list[str]


def _malformed(msg: str) -> MalformedBundle:
    return MalformedBundle(msg)


def _object(value, name: str, keys: list[str]) -> dict:
    if not isinstance(value, dict):
        raise _malformed(f"{name} must be an object")
    if sorted(value.keys()) != sorted(keys):
        raise _malformed(
            f"{name} must have exactly the keys {', '.join(sorted(keys))}; "
            f"got {', '.join(sorted(value.keys()))}"
        )
    return value


def _lower_hex(value, name: str, chars: int) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != chars
        or not re.fullmatch(r"[0-9a-f]*", value)
    ):
        raise _malformed(f"{name} must be {chars} lowercase hexadecimal characters")
    return bytes.fromhex(value)


def _u64_string(value, name: str) -> int:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"0|[1-9][0-9]*", value)
        or int(value) > _U64_MAX
    ):
        raise _malformed(
            f"{name} must be a canonical decimal string of an unsigned 64-bit integer"
        )
    return int(value)


def parse_anchor_pin(value: str) -> AnchorPin | None:
    """Parse ``<size>:<64 lowercase hex>``; ``None`` on any deviation."""
    m = re.fullmatch(r"(0|[1-9][0-9]*):([0-9a-f]{64})", value or "")
    if not m or int(m.group(1)) > _U64_MAX:
        return None
    return AnchorPin(size=int(m.group(1)), root=bytes.fromhex(m.group(2)))


def parse_bundle_json(text: str) -> dict:
    """Parse bundle JSON refusing duplicate object keys at any depth."""

    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise _malformed(f'duplicate JSON object key "{key}"')
            obj[key] = value
        return obj

    try:
        bundle = json.loads(text, object_pairs_hook=no_duplicates)
    except MalformedBundle:
        raise
    except (json.JSONDecodeError, RecursionError) as e:
        raise _malformed(f"bundle JSON: {e}") from e
    if not isinstance(bundle, dict):
        raise _malformed("bundle must be a JSON object")
    return bundle


def verify_bundle(
    bundle: dict,
    pinned_public_key: bytes,
    anchor_pin: AnchorPin | None = None,
    *,
    openssl: str | Path,
) -> BundleVerdict:
    """Verify a parsed bundle; raise MalformedBundle/InvalidBundle."""
    schema = bundle.get("schema")
    old = (
        re.fullmatch(r"olympus-checkpoint-bundle/v([1-5])", schema)
        if isinstance(schema, str)
        else None
    )
    if old:
        raise _malformed(
            f"{schema} predates the BLAKE3 snapshot tree (ADR-0048 step 4): it binds a "
            "Poseidon root and Baby Jubjub signatures, which this verifier no longer checks"
        )
    if schema not in (BUNDLE_SCHEMA_V7, BUNDLE_SCHEMA_V6):
        raise _malformed(f"unsupported bundle schema: {schema!r}")
    legacy = schema == BUNDLE_SCHEMA_V6
    _object(
        bundle,
        "bundle",
        ["schema", "checkpoint", "append", "digests", "pq_signature", "ed25519", "anchor_hash"]
        if legacy
        else [
            "schema",
            "anchoring",
            "checkpoint",
            "append",
            "digests",
            "pq_signature",
            "ed25519",
            "anchor_hash",
            "consistency",
        ],
    )

    c = _object(
        bundle["checkpoint"],
        "checkpoint",
        [
            "id",
            "format_version",
            "checkpoint_scope",
            "shard_id",
            "snapshot_root",
            "size",
            "signed_at_unix",
            "prior_root",
            "blake3_smt_root",
        ],
    )
    if not isinstance(c["id"], str):
        raise _malformed("checkpoint.id must be a string")
    if c["format_version"] != "3":
        raise _malformed('checkpoint.format_version must be "3"')
    if c["checkpoint_scope"] != "shard":
        raise _malformed('checkpoint.checkpoint_scope must be "shard"')
    if not isinstance(c["shard_id"], str) or not _SHARD_ID.fullmatch(c["shard_id"]):
        raise _malformed("checkpoint.shard_id is not a valid shard identifier")
    checkpoint = v6.CheckpointV6(
        shard_id=c["shard_id"],
        snapshot_root=_lower_hex(c["snapshot_root"], "checkpoint.snapshot_root", 64),
        size=_u64_string(c["size"], "checkpoint.size"),
        signed_at_unix=_u64_string(c["signed_at_unix"], "checkpoint.signed_at_unix"),
        prior_root=_lower_hex(c["prior_root"], "checkpoint.prior_root", 64),
        blake3_smt_root=_lower_hex(c["blake3_smt_root"], "checkpoint.blake3_smt_root", 64),
    )

    a = _object(bundle["append"], "append", ["append_leaf", "append_siblings", "append_bits"])
    depth = snapshot_tree.SNAPSHOT_DEPTH
    if not isinstance(a["append_siblings"], list) or len(a["append_siblings"]) != depth:
        raise _malformed(f"append.append_siblings must hold {depth} entries")
    if (
        not isinstance(a["append_bits"], list)
        or len(a["append_bits"]) != depth
        or any(type(bit) is not int or bit not in (0, 1) for bit in a["append_bits"])
    ):
        raise _malformed(f"append.append_bits must hold {depth} entries, each 0 or 1")
    append_leaf = _lower_hex(a["append_leaf"], "append.append_leaf", 64)
    siblings = [
        _lower_hex(s, f"append.append_siblings[{i}]", 64)
        for i, s in enumerate(a["append_siblings"])
    ]

    d = _object(bundle["digests"], "digests", ["statement", "transition", "smt_root", "doc"])
    stated = {
        "statement": _lower_hex(d["statement"], "digests.statement", 64),
        "transition": _lower_hex(d["transition"], "digests.transition", 64),
        "smt_root": _lower_hex(d["smt_root"], "digests.smt_root", 64),
    }

    pq = _object(
        bundle["pq_signature"], "pq_signature", ["suite", "key_id_hex", "signature_hex", "doc"]
    )
    if pq["suite"] != v6.PQ_SUITE:
        raise _malformed(f'pq_signature.suite must be "{v6.PQ_SUITE}"')
    key_id = _lower_hex(pq["key_id_hex"], "pq_signature.key_id_hex", 64)
    signature = _lower_hex(
        pq["signature_hex"], "pq_signature.signature_hex", 2 * v6.SIGNATURE_LEN
    )

    e = _object(
        bundle["ed25519"],
        "ed25519",
        ["scheme", "pubkey_hex", "signature_hex", "message_hex", "message_doc"],
    )
    ed_pubkey = _lower_hex(e["pubkey_hex"], "ed25519.pubkey_hex", 64)
    ed_signature = _lower_hex(e["signature_hex"], "ed25519.signature_hex", 128)
    ed_message = _lower_hex(e["message_hex"], "ed25519.message_hex", 64)

    h = _object(
        bundle["anchor_hash"], "anchor_hash", ["algorithm", "domain", "value_hex", "recompute_doc"]
    )
    if h["algorithm"] != "BLAKE3" or h["domain"] != "OLY:CHECKPOINT_ANCHOR:V3":
        raise _malformed(
            'anchor_hash must be algorithm "BLAKE3", domain "OLY:CHECKPOINT_ANCHOR:V3"'
        )
    stated_anchor = _lower_hex(h["value_hex"], "anchor_hash.value_hex", 64)

    consistency = None
    if not legacy:
        if bundle["anchoring"] not in ("anchored", "unanchored"):
            raise _malformed('anchoring must be "anchored" or "unanchored"')
        if (bundle["anchoring"] == "anchored") != (bundle["consistency"] is not None):
            raise _malformed("anchoring label disagrees with the consistency block's presence")
        if bundle["consistency"] is not None:
            k = _object(
                bundle["consistency"],
                "consistency",
                ["anchor_size", "anchor_root", "nodes", "digest"],
            )
            max_nodes = 2 * snapshot_tree.SNAPSHOT_DEPTH
            if not isinstance(k["nodes"], list) or len(k["nodes"]) > max_nodes:
                raise _malformed(f"consistency.nodes must hold at most {max_nodes} entries")
            consistency = (
                _u64_string(k["anchor_size"], "consistency.anchor_size"),
                _lower_hex(k["anchor_root"], "consistency.anchor_root", 64),
                [
                    _lower_hex(n, f"consistency.nodes[{i}]", 64)
                    for i, n in enumerate(k["nodes"])
                ],
                _lower_hex(k["digest"], "consistency.digest", 64),
            )

    lines: list[str] = []
    digests = v6.digests(checkpoint)
    for name, got in (
        ("statement", digests.statement),
        ("transition", digests.transition),
        ("smt_root", digests.smt_root),
    ):
        if stated[name] != got:
            raise InvalidBundle(
                f"[1/5 digests] digests.{name} is not the digest of the checkpoint fields"
            )
    lines.append(f"OK   [1/5 digests]    statement {digests.statement.hex()}")
    try:
        v6.verify_checkpoint(
            checkpoint,
            append_leaf,
            siblings,
            a["append_bits"],
            pinned_public_key,
            key_id,
            signature,
            openssl=openssl,
        )
    except v6.CheckpointV6Error as err:
        raise InvalidBundle(f"[2/5 checkpoint] {err.code}: {err}") from err
    lines.append(
        "OK   [2/5 checkpoint] append path and SLH-DSA-SHA2-256s signature "
        f"under the pinned key {key_id.hex()}"
    )
    anchor = v6.anchor_hash(checkpoint, key_id, signature)
    if anchor != stated_anchor:
        raise InvalidBundle(
            f"[3/5 anchor] recomputed {anchor.hex()}, bundle states {stated_anchor.hex()}"
        )
    lines.append(f"OK   [3/5 anchor]     BLAKE3 {anchor.hex()}")
    if ed_message != anchor:
        raise InvalidBundle("[4/5 Ed25519] ed25519.message_hex is not the anchor digest")
    if not verify_ed25519(ed_pubkey, anchor, ed_signature, openssl=openssl):
        raise InvalidBundle("[4/5 Ed25519] signature does not verify over the anchor digest")
    lines.append(f"OK   [4/5 Ed25519]    signer {ed_pubkey.hex()}")
    lines.append(
        f"shard {checkpoint.shard_id}, size {checkpoint.size}, "
        f"root {checkpoint.snapshot_root.hex()}, "
        f"signed_at_unix {checkpoint.signed_at_unix} (claimed-time)"
    )

    if consistency is None:
        if legacy:
            reason = "legacy_v6_no_consistency_proof"
            lines.append(
                "UNANCHORED (signature valid; legacy v6 bundle carries no consistency proof)"
            )
        else:
            reason = "no_consistency_proof"
            lines.append("UNANCHORED (signature valid; bundle carries no consistency proof)")
        return BundleVerdict("UNANCHORED", reason, lines)
    anchor_size, anchor_root, nodes, digest = consistency
    if anchor_pin is None:
        lines.append("UNANCHORED (signature valid; no anchor pin supplied)")
        return BundleVerdict("UNANCHORED", "no_anchor_pin", lines)
    if anchor_pin.size != anchor_size or anchor_pin.root != anchor_root:
        raise InvalidBundle(
            f"[5/5 consistency] anchor_mismatch: carried anchor size {anchor_size} "
            f"root {anchor_root.hex()} is not the pinned anchor size {anchor_pin.size} "
            f"root {anchor_pin.root.hex()}"
        )
    try:
        snapshot_tree.verify_consistency(
            checkpoint.shard_id,
            anchor_pin.size,
            anchor_pin.root,
            checkpoint.size,
            checkpoint.snapshot_root,
            nodes,
            digest,
        )
    except snapshot_tree.SnapshotTreeError as err:
        raise InvalidBundle(f"[5/5 consistency] {err.code}: {err}") from err
    lines.append(
        "OK   [5/5 consistency] proof folds from pinned anchor "
        f"size {anchor_pin.size} root {anchor_pin.root.hex()}"
    )
    lines.append(
        f"VALID (anchored: signer {key_id.hex()}, shard {checkpoint.shard_id}, "
        f"anchor size {anchor_pin.size} root {anchor_pin.root.hex()})"
    )
    return BundleVerdict("VALID", None, lines)
