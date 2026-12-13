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
first, then trusted non-origin members, then the rest, and verification
stops at the threshold, reporting duplicates and the unexamined remainder.
A malformed or invalid approval is not counted rather than raised, as in
the producer. Signature verification shells out to a trusted OpenSSL 3.5+
(see :mod:`olympus_manifest.slh_dsa`).

Counting is not acceptance: :func:`verify_quorum_v3` (offline, roster a
subset of ``trusted ∪ {origin}``) and :func:`verify_quorum_v3_federation`
(roster exactly the pin) require an explicit non-empty trusted-witness
set, the origin on the roster with a counted approval, and a counted
non-origin trusted witness. The bare count is
:func:`count_quorum_v3_approvals_unanchored`, named non-authoritative.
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
class QuorumCount:
    """A bare approval count, with no trust judgement. Not a verdict."""

    valid_approvals: int
    threshold: int
    roster_size: int
    duplicate_approvals: int = 0
    not_checked: int = 0

    @property
    def threshold_met(self) -> bool:
        return self.valid_approvals >= self.threshold


@dataclass(frozen=True)
class QuorumOutcome:
    """The witness-anchored verdict; ``accepts`` is the only accepting
    judgement, threshold alone never accepts."""

    valid_approvals: int
    threshold: int
    roster_size: int
    duplicate_approvals: int = 0
    not_checked: int = 0
    origin_approved: bool = False
    trusted_counted: int = 0
    anchored: bool = False
    rejection: str | None = None

    @property
    def threshold_met(self) -> bool:
        return self.valid_approvals >= self.threshold

    @property
    def accepts(self) -> bool:
        return self.threshold_met and self.anchored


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


def _count_approvals(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    trusted: Sequence[bytes],
    openssl: str | Path,
) -> tuple[list[bytes], set[bytes], int, int]:
    """Counting core: origin first, then trusted non-origin members,
    then the rest, so early exit never skips an anchor-relevant
    approval. ``trusted`` is empty only on the unanchored path."""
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
    trusted_set = set(trusted)

    def group(approval: Approval) -> int:
        if approval.key_id == origin_key_id:
            return 0
        member = by_id.get(approval.key_id)
        return 1 if member is not None and member in trusted_set else 2

    ordered = sorted(approvals, key=group)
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
    return members, counted, duplicate_approvals, not_checked


def count_quorum_v3_approvals_unanchored(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    *,
    openssl: str | Path,
) -> QuorumCount:
    """Count distinct roster approvals WITHOUT any witness-anchor
    check. Not a verdict; never accept a checkpoint as witnessed on it.
    Caps are refused before any signature is checked (and before
    OpenSSL runs)."""
    members, counted, duplicates, not_checked = _count_approvals(
        cp, origin_key_id, threshold, roster, approvals, [], openssl
    )
    return QuorumCount(
        valid_approvals=len(counted),
        threshold=threshold,
        roster_size=len(members),
        duplicate_approvals=duplicates,
        not_checked=not_checked,
    )


def _anchored_outcome(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    trusted_witnesses: Sequence[bytes],
    roster_rejection: str | None,
    openssl: str | Path,
) -> QuorumOutcome:
    if not trusted_witnesses:
        raise CheckpointQuorumV3Error(
            "empty_trusted_witness_set",
            "checkpoint quorum verification requires a non-empty "
            "trusted-witness set",
        )
    trusted = _canonical_roster(trusted_witnesses)
    members, counted, duplicates, not_checked = _count_approvals(
        cp, origin_key_id, threshold, roster, approvals, trusted, openssl
    )
    origin_member = next(
        (key for key in members if v6.key_id(key) == origin_key_id), None
    )
    origin_approved = origin_member is not None and origin_member in counted
    trusted_counted = sum(
        1 for member in counted if member != origin_member and member in trusted
    )
    if origin_member is None:
        rejection = "origin_not_on_roster"
    elif roster_rejection is not None:
        rejection = roster_rejection
    elif not origin_approved:
        rejection = "origin_approval_missing"
    elif trusted_counted == 0:
        rejection = "no_trusted_witness_counted"
    else:
        rejection = None
    return QuorumOutcome(
        valid_approvals=len(counted),
        threshold=threshold,
        roster_size=len(members),
        duplicate_approvals=duplicates,
        not_checked=not_checked,
        origin_approved=origin_approved,
        trusted_counted=trusted_counted,
        anchored=rejection is None,
        rejection=rejection,
    )


def verify_quorum_v3(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    trusted_witnesses: Sequence[bytes],
    *,
    openssl: str | Path,
) -> QuorumOutcome:
    """Verify offline: explicit non-empty trusted-witness set, origin
    on the roster with a counted approval, a counted non-origin trusted
    witness, and every non-origin roster member trusted — a grafted
    roster counts but does not anchor."""
    trusted = _canonical_roster(trusted_witnesses) if trusted_witnesses else []
    subset = all(
        v6.key_id(key) == origin_key_id or key in trusted
        for key in _canonical_roster(roster)
    )
    return _anchored_outcome(
        cp,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        None if subset else "roster_not_subset_of_trusted",
        openssl,
    )


def verify_quorum_v3_federation(
    cp: v6.CheckpointV6,
    origin_key_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[Approval],
    trusted_witnesses: Sequence[bytes],
    pinned_roster: Sequence[bytes],
    *,
    openssl: str | Path,
) -> QuorumOutcome:
    """Verify for federation: roster must exactly match ``pinned_roster``."""
    exact = _canonical_roster(roster) == _canonical_roster(pinned_roster)
    return _anchored_outcome(
        cp,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        None if exact else "roster_pin_mismatch",
        openssl,
    )
