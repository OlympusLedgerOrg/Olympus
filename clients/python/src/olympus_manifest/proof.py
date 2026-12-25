"""Verify Olympus record proof bundles against a manifest root.

Ports ``olympus_manifest::proof::verify``. The bundle's human-readable
``(shard_id, record_id, record_version)`` is re-derived into the tree key and
checked against the proof's key, so a valid proof for one leaf cannot be
relabelled as a different record.

The bundle is parsed strictly (audit L5): exactly the fields the Rust
``RecordProofBundle`` serialises (``content_hash`` only for inclusion),
hash fields as exactly 64 lowercase hex characters, and ``version`` /
``record_version`` as unsigned 64-bit integers. Unknown fields,
ill-typed values, and out-of-range integers are
:attr:`Verdict.MALFORMED` with a named reason — never silently ignored
and never an escaping exception.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from enum import Enum

from . import hashing, smt

RECORD_PROOF_SCHEMA = "olympus.record-proof/v1"
MANIFEST_SCHEMA = "olympus.dataset-manifest/v1"

_U64_MAX = (1 << 64) - 1
_HASH32_HEX = re.compile(r"[0-9a-f]{64}")

# Exactly the fields ``RecordProofBundle`` serialises; ``content_hash``
# is skipped when empty (exclusion), so it is the only optional one.
_BUNDLE_FIELDS = frozenset(
    {
        "schema",
        "dataset_id",
        "version",
        "manifest_root",
        "shard_id",
        "record_id",
        "record_version",
        "kind",
        "content_hash",
        "smt_proof",
    }
)
_REQUIRED_FIELDS = _BUNDLE_FIELDS - {"content_hash"}


class Verdict(str, Enum):
    """Outcome of verifying a record proof bundle."""

    VALID = "valid"
    ROOT_MISMATCH = "root_mismatch"
    KEY_MISMATCH = "key_mismatch"
    CONTENT_MISMATCH = "content_mismatch"
    KIND_MISMATCH = "kind_mismatch"
    SMT_INVALID = "smt_invalid"
    MALFORMED = "malformed"
    LABEL_MISMATCH = "label_mismatch"

    @property
    def is_valid(self) -> bool:
        return self is Verdict.VALID


@dataclass(frozen=True)
class ProofVerdict:
    """A :class:`Verdict` plus the named reason it was reached.

    ``reason`` is ``None`` exactly for :attr:`Verdict.VALID`; every
    other verdict names the field or check that decided it, so a
    rejection is never a bare class.
    """

    verdict: Verdict
    reason: str | None = None

    @property
    def is_valid(self) -> bool:
        return self.verdict.is_valid


def _is_u64(value: object) -> bool:
    return type(value) is int and 0 <= value <= _U64_MAX


def record_tree_key(shard_id: str, record_id: str, version: int) -> bytes:
    """The SMT tree key for a manifest record (matches the Rust derivation).

    ``version`` must be an unsigned 64-bit integer (the Rust ``u64``);
    anything else raises ``ValueError`` naming the bound instead of
    escaping as ``struct.error`` from the key derivation.
    """
    if not _is_u64(version):
        raise ValueError("record version must be an unsigned 64-bit integer")
    rkey = hashing.record_key(hashing.RECORD_TYPE, record_id, version)
    return hashing.shard_record_key(shard_id, rkey)


def _hash32_field(bundle: dict, field: str) -> bytes | ProofVerdict:
    value = bundle.get(field)
    if not isinstance(value, str) or not _HASH32_HEX.fullmatch(value):
        return ProofVerdict(
            Verdict.MALFORMED,
            f"{field} must be exactly 64 lowercase hex characters",
        )
    return bytes.fromhex(value)


def verify_detailed(bundle: dict, expected_root: bytes) -> ProofVerdict:
    """Verify ``bundle`` against an authenticated ``expected_root`` (32 bytes).

    The caller must establish that ``expected_root`` is the real committed root
    (by hashing the anchored manifest document); this proves the record
    relationship *given* that root.

    Untrusted input is fully validated: any missing, unknown, or
    ill-typed field, malformed hex, or out-of-range integer yields
    :attr:`Verdict.MALFORMED` with a reason rather than raising.
    """
    if not isinstance(bundle, dict):
        return ProofVerdict(Verdict.MALFORMED, "bundle must be an object")
    if any(not isinstance(key, str) for key in bundle):
        return ProofVerdict(Verdict.MALFORMED, "bundle keys must be strings")
    if bundle.get("schema") != RECORD_PROOF_SCHEMA:
        return ProofVerdict(
            Verdict.LABEL_MISMATCH,
            f"schema must be {RECORD_PROOF_SCHEMA!r}",
        )
    unknown = sorted(set(bundle.keys()) - _BUNDLE_FIELDS)
    if unknown:
        return ProofVerdict(
            Verdict.MALFORMED, f"unknown bundle field(s): {', '.join(unknown)}"
        )
    missing = sorted(_REQUIRED_FIELDS - set(bundle.keys()))
    if missing:
        return ProofVerdict(
            Verdict.MALFORMED, f"missing bundle field(s): {', '.join(missing)}"
        )
    if not isinstance(expected_root, bytes) or len(expected_root) != 32:
        return ProofVerdict(
            Verdict.MALFORMED, "expected_root must be exactly 32 bytes"
        )

    sp = bundle["smt_proof"]
    kind = bundle["kind"]
    if not isinstance(sp, dict):
        return ProofVerdict(Verdict.MALFORMED, "smt_proof must be an object")
    if any(not isinstance(key, str) for key in sp):
        return ProofVerdict(Verdict.MALFORMED, "smt_proof keys must be strings")
    if kind not in ("inclusion", "exclusion"):
        return ProofVerdict(
            Verdict.MALFORMED, 'kind must be "inclusion" or "exclusion"'
        )
    if not isinstance(bundle["dataset_id"], str):
        return ProofVerdict(Verdict.MALFORMED, "dataset_id must be a string")
    if not _is_u64(bundle["version"]):
        return ProofVerdict(
            Verdict.MALFORMED, "version must be an unsigned 64-bit integer"
        )
    if not _is_u64(bundle["record_version"]):
        return ProofVerdict(
            Verdict.MALFORMED, "record_version must be an unsigned 64-bit integer"
        )
    shard_id = bundle["shard_id"]
    record_id = bundle["record_id"]
    if not isinstance(shard_id, str) or not isinstance(record_id, str):
        return ProofVerdict(
            Verdict.MALFORMED, "shard_id and record_id must be strings"
        )
    claimed_root = _hash32_field(bundle, "manifest_root")
    if isinstance(claimed_root, ProofVerdict):
        return claimed_root
    # The untagged SMT proof carries provenance fields only for existence.
    sp_unknown = sorted(
        set(sp.keys()) - smt._EXISTENCE_FIELDS - smt._NONEXISTENCE_FIELDS
    )
    if sp_unknown:
        return ProofVerdict(
            Verdict.MALFORMED,
            f"unknown smt_proof field(s): {', '.join(sp_unknown)}",
        )
    is_existence = "value_hash" in sp and "shard_id" in sp
    if (kind == "inclusion") != is_existence:
        return ProofVerdict(
            Verdict.KIND_MISMATCH,
            f"kind {kind!r} disagrees with the smt_proof variant",
        )
    expected_fields = smt._EXISTENCE_FIELDS if is_existence else smt._NONEXISTENCE_FIELDS
    if set(sp.keys()) != expected_fields:
        absent = sorted(expected_fields - set(sp.keys()))
        extra = sorted(set(sp.keys()) - expected_fields)
        detail = []
        if absent:
            detail.append(f"missing {', '.join(absent)}")
        if extra:
            detail.append(f"unexpected {', '.join(extra)}")
        return ProofVerdict(
            Verdict.MALFORMED, f"smt_proof fields are not exact: {'; '.join(detail)}"
        )

    # content_hash is the committed leaf value for inclusion and is
    # absent (or the producer's empty string) for exclusion; a stated
    # hash on an exclusion bundle is a field this kind does not carry.
    # Checked after the kind/variant agreement so a relabelled
    # inclusion bundle stays KIND_MISMATCH.
    if kind == "exclusion" and "content_hash" in bundle and bundle["content_hash"] != "":
        return ProofVerdict(
            Verdict.MALFORMED,
            "content_hash must be absent or empty for an exclusion proof",
        )

    try:
        expected_key = record_tree_key(shard_id, record_id, bundle["record_version"])
    except (ValueError, struct.error) as exc:
        return ProofVerdict(Verdict.MALFORMED, str(exc))

    # Anchor check after the structural validation above.
    if claimed_root != expected_root:
        return ProofVerdict(
            Verdict.ROOT_MISMATCH,
            "manifest_root is not the pinned expected root",
        )

    # Byte fields are structurally validated here so a malformed
    # encoding (int aliasing, booleans, uppercase hex, wrong length)
    # is MALFORMED naming the field, not a fold failure.
    byte_fields = ["key", "root_hash"] + (["value_hash"] if is_existence else [])
    for field in byte_fields:
        try:
            smt._to_hash32(sp[field])
        except (ValueError, TypeError) as exc:
            return ProofVerdict(
                Verdict.MALFORMED, f"smt_proof.{field} is malformed: {exc}"
            )
    if is_existence and not isinstance(sp["shard_id"], str):
        return ProofVerdict(
            Verdict.MALFORMED, "smt_proof.shard_id must be a string"
        )
    siblings = sp["siblings"]
    if not isinstance(siblings, list) or len(siblings) != hashing.SMT_DEPTH:
        return ProofVerdict(
            Verdict.MALFORMED,
            f"smt_proof.siblings must hold {hashing.SMT_DEPTH} entries",
        )
    for index, sibling in enumerate(siblings):
        try:
            smt._to_hash32(sibling)
        except (ValueError, TypeError) as exc:
            return ProofVerdict(
                Verdict.MALFORMED,
                f"smt_proof.siblings[{index}] is malformed: {exc}",
            )

    try:
        # The key carries only a 64-bit projection of the shard, so two
        # shard ids can share a prefix; the leaf binds the full shard id
        # and must be the one this bundle names (deep audit M6-P2-1).
        if is_existence and sp["shard_id"] != shard_id:
            return ProofVerdict(
                Verdict.KEY_MISMATCH,
                "bundle shard_id is not the leaf's shard_id",
            )
        if smt._to_bytes(sp["key"]) != expected_key:
            return ProofVerdict(
                Verdict.KEY_MISMATCH,
                "smt_proof key is not the derived record tree key",
            )
        if kind == "inclusion":
            stated = _hash32_field(bundle, "content_hash")
            if isinstance(stated, ProofVerdict):
                return stated
            if smt._to_bytes(sp["value_hash"]) != stated:
                return ProofVerdict(
                    Verdict.CONTENT_MISMATCH,
                    "content_hash is not the committed leaf value_hash",
                )
            if smt.verify_existence(sp, expected_root):
                return ProofVerdict(Verdict.VALID)
            return ProofVerdict(
                Verdict.SMT_INVALID, "existence proof does not fold to the root"
            )
        if smt.verify_nonexistence(sp, expected_root):
            return ProofVerdict(Verdict.VALID)
        return ProofVerdict(
            Verdict.SMT_INVALID, "non-existence proof does not fold to the root"
        )
    except (KeyError, ValueError, TypeError) as exc:
        return ProofVerdict(Verdict.MALFORMED, f"malformed smt_proof: {exc}")


def verify(bundle: dict, expected_root: bytes) -> Verdict:
    """Verify ``bundle`` against an authenticated ``expected_root`` (32 bytes).

    The verdict class only; :func:`verify_detailed` also names the
    reason. Untrusted input never raises.
    """
    return verify_detailed(bundle, expected_root).verdict


def verify_against_manifest_detailed(bundle: dict, manifest: dict) -> ProofVerdict:
    """Verify ``bundle`` against ``manifest``, binding every label.

    Bundle and manifest schemas, dataset and version must agree, and — for
    inclusion, where the SMT proof carries the leaf-bound provenance triple —
    the manifest metadata ``parser_id`` / ``canonical_parser_version`` /
    ``model_hash`` must match that triple, and the bundle's ``shard_id``
    must be one the manifest lists. Any mismatch is
    :attr:`Verdict.LABEL_MISMATCH`, never a warning followed by ``VALID``.
    (Exclusion proofs carry no provenance triple; their labels are still
    bound to the manifest.)

    Returns :attr:`Verdict.MALFORMED` if the manifest's ``manifest_root``
    is missing or not exactly 64 lowercase hex characters.
    """
    if not isinstance(bundle, dict) or not isinstance(manifest, dict):
        return ProofVerdict(
            Verdict.MALFORMED, "bundle and manifest must be objects"
        )
    if (
        manifest.get("schema") != MANIFEST_SCHEMA
        or bundle.get("schema") != RECORD_PROOF_SCHEMA
        or bundle.get("dataset_id") != manifest.get("dataset_id")
        or bundle.get("version") != manifest.get("version")
    ):
        return ProofVerdict(
            Verdict.LABEL_MISMATCH,
            "bundle and manifest schema, dataset_id, or version disagree",
        )
    if bundle.get("kind") == "inclusion":
        sp = bundle.get("smt_proof")
        metadata = manifest.get("metadata")
        if not isinstance(sp, dict) or not isinstance(metadata, dict):
            return ProofVerdict(
                Verdict.MALFORMED, "smt_proof and manifest metadata must be objects"
            )
        if (
            sp.get("parser_id") != metadata.get("parser_id")
            or sp.get("canonical_parser_version")
            != metadata.get("canonical_parser_version")
            or sp.get("model_hash") != metadata.get("model_hash")
        ):
            return ProofVerdict(
                Verdict.LABEL_MISMATCH,
                "manifest metadata provenance disagrees with the proof",
            )
        # An included record's shard must be one the manifest lists. An
        # exclusion may name any shard: the record is truly absent from it.
        shards = manifest.get("shards")
        if not isinstance(shards, list) or not any(
            isinstance(entry, dict) and entry.get("shard_id") == bundle.get("shard_id")
            for entry in shards
        ):
            return ProofVerdict(
                Verdict.LABEL_MISMATCH,
                "the manifest does not list the bundle's shard_id",
            )
    expected_root = _hash32_field(manifest, "manifest_root")
    if isinstance(expected_root, ProofVerdict):
        return expected_root
    return verify_detailed(bundle, expected_root)


def verify_against_manifest(bundle: dict, manifest: dict) -> Verdict:
    """Verify ``bundle`` against ``manifest``, binding every label.

    The verdict class only; :func:`verify_against_manifest_detailed`
    also names the reason.
    """
    return verify_against_manifest_detailed(bundle, manifest).verdict
