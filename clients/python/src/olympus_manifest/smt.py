"""Relying-party verification of Olympus SMT membership proofs.

Ports ``olympus_crypto::smt::verify_existence_proof`` /
``verify_nonexistence_proof``, and (ADR-0044) their shard-scoped
counterparts ``verify_existence_proof_against_shard_root`` /
``verify_nonexistence_proof_against_shard_root``. A proof dict uses the same
field names the Rust ``Proof`` enum serialises (``key``/``value_hash``/
``siblings``/``root_hash`` as byte arrays, provenance fields as strings).

The global-root verifiers require a caller-pinned ``expected_root``: the
anchor must come from a source the caller authenticated independently of
the proof (e.g. a pinned checkpoint or manifest root), never from the
proof's own ``root_hash`` — a proof checked only against its own root is
self-anchoring and proves nothing.

Proof dicts are parsed strictly (audit L5): exactly the fields the
Rust ``Proof`` enum serialises, byte fields as JSON byte arrays or
lowercase hex (never an int aliased to zero bytes, never booleans,
never hex whitespace/uppercase). Anything else returns ``False``.
"""

from __future__ import annotations

import re
from typing import Any

from . import hashing

_LOWER_HEX = re.compile(r"[0-9a-f]*")

# The exact field sets the Rust ``Proof`` enum serialises
# (``olympus_crypto::smt::ExistenceProof`` / ``NonExistenceProof``).
# A proof dict carrying any other field is not a proof this verifier
# understands, however well the known fields fold.
_EXISTENCE_FIELDS = frozenset(
    {
        "key",
        "value_hash",
        "shard_id",
        "parser_id",
        "canonical_parser_version",
        "model_hash",
        "siblings",
        "root_hash",
    }
)
_NONEXISTENCE_FIELDS = frozenset({"key", "siblings", "root_hash"})


def _to_bytes(v: Any) -> bytes:
    """Accept a JSON byte-array (list[int]), lowercase hex, or ``bytes``.

    Strict about every aliasing ``bytes(v)`` / ``bytes.fromhex(v)``
    would otherwise allow: an ``int`` is not that many zero bytes, a
    ``bool`` is not a byte (in a list either), and hex must be
    lowercase with no whitespace. Raises ``ValueError``/``TypeError``
    on malformed input; the public verifiers catch these and return
    ``False`` so untrusted proofs never crash a caller.
    """
    if isinstance(v, bytes):
        return v
    if isinstance(v, str):
        if len(v) % 2 or not _LOWER_HEX.fullmatch(v):
            raise ValueError("expected even-length lowercase hex")
        return bytes.fromhex(v)
    if isinstance(v, list):
        if any(type(item) is not int or not 0 <= item <= 255 for item in v):
            raise ValueError("byte array entries must be integers in 0..=255")
        return bytes(v)
    raise TypeError(
        f"expected byte array, lowercase hex, or bytes, got {type(v).__name__}"
    )


def _has_exact_fields(proof: Any, fields: frozenset) -> bool:
    return isinstance(proof, dict) and set(proof.keys()) == fields


def _to_hash32(v: Any) -> bytes:
    """Like :func:`_to_bytes` but requires exactly 32 bytes."""
    b = _to_bytes(v)
    if len(b) != 32:
        raise ValueError("expected 32 bytes")
    return b


def _is_expected_root(expected_root: object) -> bool:
    """True iff ``expected_root`` is exactly 32 ``bytes``.

    ``None``, a hex ``str``, ``bytearray``/list forms, and any other length
    are rejected: the anchor's type is part of the contract, so a caller
    that has not pinned a real root fails closed instead of silently
    verifying against the proof's own root.
    """
    return isinstance(expected_root, bytes) and len(expected_root) == 32


def verify_existence(proof: dict, expected_root: bytes) -> bool:
    """Verify an existence proof against the required pinned ``expected_root``.

    ``expected_root`` is a required positional argument and must be exactly
    32 ``bytes`` naming a root the caller authenticated independently of
    the proof. Returns ``False`` (never raises) for a ``None``/wrong-type/
    wrong-length ``expected_root``, a proof ``root_hash`` that does not
    equal it, or any malformed or missing proof field.
    """
    if not _is_expected_root(expected_root):
        return False
    try:
        if not _has_exact_fields(proof, _EXISTENCE_FIELDS):
            return False
        siblings = proof.get("siblings", [])
        if not isinstance(siblings, list) or len(siblings) != hashing.SMT_DEPTH:
            return False
        root = _to_hash32(proof["root_hash"])
        if root != expected_root:
            return False
        shard_id = proof.get("shard_id", "")
        parser_id = proof.get("parser_id", "")
        cpv = proof.get("canonical_parser_version", "")
        model_hash = proof.get("model_hash", "")
        if not (
            isinstance(shard_id, str)
            and isinstance(parser_id, str)
            and isinstance(cpv, str)
            and isinstance(model_hash, str)
            and shard_id
            and parser_id
            and cpv
            and model_hash
        ):
            return False
        key = _to_hash32(proof["key"])
        if not hashing.shard_id_matches_key(shard_id, key):
            return False
        start = hashing.leaf_hash(
            shard_id.encode("utf-8"),
            key,
            _to_hash32(proof["value_hash"]),
            parser_id.encode("utf-8"),
            cpv.encode("utf-8"),
            model_hash.encode("utf-8"),
        )
        sibs = [_to_hash32(s) for s in siblings]
        return hashing.fold_to_root(key, start, sibs) == expected_root
    except (KeyError, ValueError, TypeError):
        return False


def verify_nonexistence(proof: dict, expected_root: bytes) -> bool:
    """Verify a non-existence proof against the required pinned ``expected_root``.

    Same anchor contract as :func:`verify_existence`: ``expected_root`` is
    a required positional argument, exactly 32 ``bytes``, authenticated by
    the caller independently of the proof. Returns ``False`` (never
    raises) for a ``None``/wrong-type/wrong-length ``expected_root``, a
    proof ``root_hash`` that does not equal it, or any malformed or
    missing proof field.
    """
    if not _is_expected_root(expected_root):
        return False
    try:
        if not _has_exact_fields(proof, _NONEXISTENCE_FIELDS):
            return False
        siblings = proof.get("siblings", [])
        if not isinstance(siblings, list) or len(siblings) != hashing.SMT_DEPTH:
            return False
        root = _to_hash32(proof["root_hash"])
        if root != expected_root:
            return False
        key = _to_hash32(proof["key"])
        sibs = [_to_hash32(s) for s in siblings]
        return hashing.fold_to_root(key, hashing.empty_leaf(), sibs) == expected_root
    except (KeyError, ValueError, TypeError):
        return False


# ── shard-scoped verification (ADR-0044 proof-serving) ──────────────────────
#
# `verify_existence`/`verify_nonexistence` above fold all 256 siblings and
# compare against the caller-pinned `expected_root` (which the proof's
# `root_hash` must also equal) — the tree's *global* root. But a
# format-3 checkpoint's SLH-DSA signature (ADR-0044 binding) covers the
# *shard subtree* root, the node at depth `SHARD_PREFIX_BITS` (64) along
# the shard's prefix. These two
# functions fold only the leaf-side `SMT_DEPTH - SHARD_PREFIX_BITS` (192)
# siblings and compare the result directly to a caller-supplied shard root
# instead — mirrors
# `olympus_crypto::smt::verify_existence_proof_against_shard_root` /
# `verify_nonexistence_proof_against_shard_root` independently (no shared
# code with the Rust side, per this SDK's verify-only re-implementation
# mandate).

_SHARD_FOLD_DEPTH = hashing.SMT_DEPTH - hashing.SHARD_PREFIX_BITS


def verify_existence_against_shard_root(
    proof: dict, shard_id: str, shard_root: bytes
) -> bool:
    """Verify an existence proof against a shard-subtree root (not the
    proof's own ``root_hash``, which is the global tree root).

    Returns ``False`` (never raises) on any malformed or missing field.
    """
    try:
        if not _has_exact_fields(proof, _EXISTENCE_FIELDS):
            return False
        siblings = proof.get("siblings", [])
        if not isinstance(siblings, list) or len(siblings) != hashing.SMT_DEPTH:
            return False
        proof_shard_id = proof.get("shard_id", "")
        parser_id = proof.get("parser_id", "")
        cpv = proof.get("canonical_parser_version", "")
        model_hash = proof.get("model_hash", "")
        if not (
            isinstance(proof_shard_id, str)
            and isinstance(parser_id, str)
            and isinstance(cpv, str)
            and isinstance(model_hash, str)
            and proof_shard_id
            and parser_id
            and cpv
            and model_hash
            and proof_shard_id == shard_id
        ):
            return False
        key = _to_hash32(proof["key"])
        if not hashing.shard_id_matches_key(proof_shard_id, key):
            return False
        start = hashing.leaf_hash(
            proof_shard_id.encode("utf-8"),
            key,
            _to_hash32(proof["value_hash"]),
            parser_id.encode("utf-8"),
            cpv.encode("utf-8"),
            model_hash.encode("utf-8"),
        )
        # Validate all 256 like the Rust and JS verifiers, though only the
        # leaf-side 192 are folded: a malformed unused sibling must not
        # make one SDK accept what the others refuse.
        all_siblings = [_to_hash32(s) for s in siblings]
        leaf_side = all_siblings[:_SHARD_FOLD_DEPTH]
        return (
            hashing.fold_to_root(key, start, leaf_side, depth=_SHARD_FOLD_DEPTH)
            == shard_root
        )
    except (KeyError, ValueError, TypeError):
        return False


def verify_nonexistence_against_shard_root(
    proof: dict, shard_id: str, shard_root: bytes
) -> bool:
    """Verify a non-existence proof against a shard-subtree root (not the
    proof's own ``root_hash``, which is the global tree root).

    Returns ``False`` (never raises) on any malformed or missing field.
    """
    try:
        if not _has_exact_fields(proof, _NONEXISTENCE_FIELDS):
            return False
        siblings = proof.get("siblings", [])
        if not isinstance(siblings, list) or len(siblings) != hashing.SMT_DEPTH:
            return False
        key = _to_hash32(proof["key"])
        if not hashing.shard_id_matches_key(shard_id, key):
            return False
        # Validate all 256 like the Rust and JS verifiers, though only the
        # leaf-side 192 are folded: a malformed unused sibling must not
        # make one SDK accept what the others refuse.
        all_siblings = [_to_hash32(s) for s in siblings]
        leaf_side = all_siblings[:_SHARD_FOLD_DEPTH]
        return (
            hashing.fold_to_root(
                key, hashing.empty_leaf(), leaf_side, depth=_SHARD_FOLD_DEPTH
            )
            == shard_root
        )
    except (KeyError, ValueError, TypeError):
        return False
