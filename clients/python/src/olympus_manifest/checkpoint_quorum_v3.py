# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""``OLY:CHECKPOINT:QUORUM:V3`` checkpoint co-signatures (ADR-0033 on
ADR-0048 step 4): an independent port of ``olympus_crypto::checkpoint_quorum``.

::

    signed   = checkpoint_v6.pq_message(origin_key_id, digests(checkpoint))
    approval = BLAKE3("OLY:CHECKPOINT:QUORUM:V3" || signed || u32be(M) || u32be(N)
                      || for each key of the sorted, deduplicated roster:
                         lp("slh-dsa-sha2-256s") || lp(public_key))

Each approval is one SLH-DSA-SHA2-256s signature over ``approval``, with the
domain as the FIPS 205 context, by a roster member named by its checkpoint key
ID (:func:`olympus_manifest.checkpoint_v6.key_id`). ``signed`` is the origin's
own checkpoint message, so an approval is never a checkpoint signature.

The threshold and roster must come from the caller's pin, never from the
approvals. ``2 <= M <= N <= 16`` and ``N >= 2`` (after deduplication) are
enforced: a violation raises :class:`CheckpointQuorumV3Error` with the
producer's code. More approvals than roster members is refused before any
signature is checked. Each member gets one attempt, the origin is attempted
first, and verification stops at the threshold, reporting duplicates and
the unexamined remainder. A malformed or invalid approval is not counted
rather than raised, as in the producer. Signature verification shells out
to a trusted OpenSSL 3.5+ (see :mod:`olympus_manifest.slh_dsa`).
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import checkpoint_v6 as v6
from .hashing import b3, length_prefixed
from .slh_dsa import verify_slh_dsa_sha2_256s

QUORUM_DOMAIN_V3 = b"OLY:CHECKPOINT:QUORUM:V3"
MAX_ROSTER = 16


class CheckpointQuorumV3Error(ValueError):
    """The threshold or roster is out of bounds; ``code`` names the rule."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Approval:
    key_id: bytes
    signature: bytes


@dataclass(frozen=True)
class QuorumOutcome:
    valid_approvals: int
    threshold: int
    roster_size: int
    duplicate_approvals: int = 0
    not_checked: int = 0

    @property
    def satisfied(self) -> bool:
        return self.valid_approvals >= self.threshold


def _canonical_roster(roster: Sequence[bytes]) -> list[bytes]:
    for key in roster:
        if not isinstance(key, bytes) or len(key) != v6.PUBLIC_KEY_LEN:
            raise TypeError(f"roster keys must be {v6.PUBLIC_KEY_LEN} bytes")
    return sorted(set(roster))


# Same order as the producer's check_bounds: roster size, then threshold.
def _check_bounds(threshold: int, roster_size: int) -> None:
    if roster_size < 2:
        raise CheckpointQuorumV3Error(
            "roster_too_small",
            "checkpoint quorum roster needs at least two distinct members, "
            f"got {roster_size}",
        )
    if roster_size > MAX_ROSTER:
        raise CheckpointQuorumV3Error(
            "roster_too_large",
            f"checkpoint quorum roster has {roster_size} distinct members, "
            f"over the maximum of {MAX_ROSTER}",
        )
    if type(threshold) is not int or not 2 <= threshold <= roster_size:
        raise CheckpointQuorumV3Error(
            "threshold_out_of_range",
            f"checkpoint quorum threshold {threshold} is outside 2..={roster_size}",
        )


def quorum_v3_message(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
) -> bytes:
    """The 32-byte message every approval signs."""
    members = _canonical_roster(roster)
    _check_bounds(threshold, len(members))
    signed = v6.pq_message(origin_key_id, v6.digests(cp))
    suite = length_prefixed(v6.PQ_SUITE.encode("ascii"))
    return b3(
        QUORUM_DOMAIN_V3
        + signed
        + struct.pack(">II", threshold, len(members))
        + b"".join(suite + length_prefixed(key) for key in members)
    )


def verify_quorum_v3(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    *,
    openssl: str | Path,
) -> QuorumOutcome:
    """Count the distinct roster members whose approval verifies.

    One attempt per member, origin first, early exit at the threshold; caps
    are refused before any signature is checked (and before OpenSSL runs).
    """
    members = _canonical_roster(roster)
    _check_bounds(threshold, len(members))
    if len(approvals) > len(members):
        raise CheckpointQuorumV3Error(
            "too_many_approvals",
            f"checkpoint quorum presents {len(approvals)} approvals for a "
            f"roster of {len(members)}",
        )
    message = quorum_v3_message(cp, origin_key_id, threshold, members)
    by_id = {v6.key_id(key): key for key in members}
    ordered = [a for a in approvals if a.key_id == origin_key_id] + [
        a for a in approvals if a.key_id != origin_key_id
    ]
    attempted: set[bytes] = set()
    counted: set[bytes] = set()
    duplicate_approvals = 0
    not_checked = 0
    for index, approval in enumerate(ordered):
        if len(counted) >= threshold:
            not_checked = len(ordered) - index
            break
        member = by_id.get(approval.key_id)
        if member is None:
            continue
        if member in attempted:
            duplicate_approvals += 1
            continue
        attempted.add(member)
        signature = approval.signature
        if not isinstance(signature, bytes) or len(signature) != v6.SIGNATURE_LEN:
            continue
        if verify_slh_dsa_sha2_256s(
            member, message, signature, QUORUM_DOMAIN_V3, openssl=openssl
        ):
            counted.add(member)
    return QuorumOutcome(
        valid_approvals=len(counted),
        threshold=threshold,
        roster_size=len(members),
        duplicate_approvals=duplicate_approvals,
        not_checked=not_checked,
    )
