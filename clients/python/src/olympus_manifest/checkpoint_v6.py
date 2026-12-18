# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""ADR-0048 step 4 checkpoint statements (checkpoint bundle v6): an
independent port of ``olympus_crypto::checkpoint_v6``.

::

    statement  = snapshot_tree.root_statement(shard_id, snapshot_root, size, signed_at_unix)
    transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
                        || lp(snapshot_root) || u64be(size))
    smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
                        || u64be(size) || lp(blake3_smt_root))
    pq_message = BLAKE3("OLY:CHECKPOINT:PQ:V1" || lp("slh-dsa-sha2-256s") || key_id
                        || statement || transition || smt_root)
    anchor     = BLAKE3("OLY:CHECKPOINT_ANCHOR:V3" || pq_message || lp(signature))

One SLH-DSA-SHA2-256s signature (FIPS 205 context ``OLY:CHECKPOINT:PQ:V1``)
over ``pq_message`` covers all three digests. The trusted public key always
comes from the caller's own pin, never from the artifact.

Failures raise :class:`CheckpointV6Error` whose ``code`` matches the producer
crate's ``CheckpointV6Error::code()``: ``empty_checkpoint``, or ``append:``,
``record:`` or ``signature:`` followed by the reason. Tree checks run before
the signature. Signature verification shells out to a trusted OpenSSL 3.5+
(see :mod:`olympus_manifest.slh_dsa`); a backend failure raises
:class:`~olympus_manifest.slh_dsa.OpenSSLVerificationError`, never a verdict.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import snapshot_tree
from .hashing import b3, length_prefixed
from .slh_dsa import verify_slh_dsa_sha2_256s

TRANSITION_DOMAIN_V2 = b"OLY:SNAPSHOT:PERSIST:V2"
SMT_ROOT_DOMAIN_V2 = b"OLY:SMT:ROOT:V2"
ANCHOR_DOMAIN_V3 = b"OLY:CHECKPOINT_ANCHOR:V3"
PQ_DOMAIN_V1 = b"OLY:CHECKPOINT:PQ:V1"
PQ_KEY_DOMAIN_V1 = b"OLY:CHECKPOINT:PQ:KEY:V1"
PQ_SUITE = "slh-dsa-sha2-256s"
PUBLIC_KEY_LEN = 64
SIGNATURE_LEN = 29_792


class CheckpointV6Error(ValueError):
    """A checkpoint or record was refused; ``code`` names the rule."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _hash32(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise TypeError(f"{name} must be 32 bytes")
    return value


def _u64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"not a u64: {value!r}")
    return struct.pack(">Q", value)


@dataclass(frozen=True)
class CheckpointV6:
    """Every field a v6 checkpoint signs."""

    shard_id: str
    snapshot_root: bytes
    size: int
    signed_at_unix: int
    prior_root: bytes
    blake3_smt_root: bytes


@dataclass(frozen=True)
class Digests:
    statement: bytes
    transition: bytes
    smt_root: bytes


def transition_message(
    shard_id: str, prior_root: bytes, snapshot_root: bytes, size: int
) -> bytes:
    return b3(
        TRANSITION_DOMAIN_V2
        + length_prefixed(shard_id.encode("utf-8"))
        + length_prefixed(_hash32(prior_root, "prior_root"))
        + length_prefixed(_hash32(snapshot_root, "snapshot_root"))
        + _u64(size)
    )


def smt_root_message(
    shard_id: str, snapshot_root: bytes, size: int, blake3_smt_root: bytes
) -> bytes:
    return b3(
        SMT_ROOT_DOMAIN_V2
        + length_prefixed(shard_id.encode("utf-8"))
        + length_prefixed(_hash32(snapshot_root, "snapshot_root"))
        + _u64(size)
        + length_prefixed(_hash32(blake3_smt_root, "blake3_smt_root"))
    )


def digests(cp: CheckpointV6) -> Digests:
    """The three digests a v6 checkpoint's signature covers."""
    return Digests(
        statement=snapshot_tree.root_statement(
            cp.shard_id, cp.snapshot_root, cp.size, cp.signed_at_unix
        ),
        transition=transition_message(
            cp.shard_id, cp.prior_root, cp.snapshot_root, cp.size
        ),
        smt_root=smt_root_message(
            cp.shard_id, cp.snapshot_root, cp.size, cp.blake3_smt_root
        ),
    )


def key_id(public_key: bytes) -> bytes:
    return b3(PQ_KEY_DOMAIN_V1 + public_key)


def pq_message(signer_key_id: bytes, d: Digests) -> bytes:
    """The 32-byte message the SLH-DSA signature signs."""
    return b3(
        PQ_DOMAIN_V1
        + length_prefixed(PQ_SUITE.encode("ascii"))
        + _hash32(signer_key_id, "key_id")
        + _hash32(d.statement, "statement")
        + _hash32(d.transition, "transition")
        + _hash32(d.smt_root, "smt_root")
    )


def anchor_hash(cp: CheckpointV6, signer_key_id: bytes, signature: bytes) -> bytes:
    """External-anchor digest of a signed v6 checkpoint."""
    return b3(
        ANCHOR_DOMAIN_V3
        + pq_message(signer_key_id, digests(cp))
        + length_prefixed(signature)
    )


def _check_signature(
    cp: CheckpointV6,
    pinned_public_key: bytes,
    signer_key_id: bytes,
    signature: bytes,
    openssl: str | Path,
) -> None:
    # Same order as checkpoint_pq::verify_checkpoint_pq: key length, key ID,
    # signature length, then FIPS 205 verification.
    if (
        not isinstance(pinned_public_key, bytes)
        or len(pinned_public_key) != PUBLIC_KEY_LEN
    ):
        raise CheckpointV6Error(
            "signature:malformed_public_key",
            f"the pinned key must be {PUBLIC_KEY_LEN} bytes",
        )
    if key_id(pinned_public_key) != _hash32(signer_key_id, "key_id"):
        raise CheckpointV6Error(
            "signature:key_id_mismatch",
            "the signature names a key other than the pinned one",
        )
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_LEN:
        raise CheckpointV6Error(
            "signature:malformed_signature",
            f"the signature must be {SIGNATURE_LEN} bytes",
        )
    message = pq_message(signer_key_id, digests(cp))
    if not verify_slh_dsa_sha2_256s(
        pinned_public_key, message, signature, PQ_DOMAIN_V1, openssl=openssl
    ):
        raise CheckpointV6Error(
            "signature:invalid_signature", "SLH-DSA-SHA2-256s verification failed"
        )


def _tree_step(prefix: str, run) -> None:
    try:
        run()
    except snapshot_tree.SnapshotTreeError as e:
        raise CheckpointV6Error(f"{prefix}:{e.code}", str(e)) from e


def verify_checkpoint(
    cp: CheckpointV6,
    append_leaf: bytes,
    siblings: Sequence[bytes],
    bits: Sequence[int],
    pinned_public_key: bytes,
    signer_key_id: bytes,
    signature: bytes,
    *,
    openssl: str | Path,
) -> None:
    """Raise unless ``append_leaf`` turns ``prior_root`` into ``snapshot_root``
    at index ``size - 1`` and the signature verifies under ``pinned_public_key``.

    A size outside the u64 domain raises a plain ``ValueError`` (malformed),
    not a ``CheckpointV6Error``, matching the Rust verifier's u64 decode."""
    _u64(cp.size)
    if cp.size == 0:
        raise CheckpointV6Error("empty_checkpoint", "checkpoint covers no records")
    _tree_step(
        "append",
        lambda: snapshot_tree.verify_append(
            append_leaf,
            siblings,
            bits,
            cp.size - 1,
            cp.size,
            cp.prior_root,
            cp.snapshot_root,
        ),
    )
    _check_signature(cp, pinned_public_key, signer_key_id, signature, openssl)


def verify_record(
    cp: CheckpointV6,
    record_leaf: bytes,
    siblings: Sequence[bytes],
    bits: Sequence[int],
    index: int,
    pinned_public_key: bytes,
    signer_key_id: bytes,
    signature: bytes,
    *,
    openssl: str | Path,
) -> None:
    """Raise unless ``record_leaf`` sits at ``index`` under the signed
    ``snapshot_root`` and the signature verifies under ``pinned_public_key``.
    An out-of-u64 size is malformed, as in :func:`verify_checkpoint`."""
    _u64(cp.size)
    _tree_step(
        "record",
        lambda: snapshot_tree.verify_inclusion(
            record_leaf, siblings, bits, index, cp.size, cp.snapshot_root
        ),
    )
    _check_signature(cp, pinned_public_key, signer_key_id, signature, openssl)
