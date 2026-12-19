# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Checkpoint bundle verification (schema v9 only): the Python
leg of the bundle verdicts the JS (``verifiers/javascript/verify.js``)
and Rust (``olympus_verifier::checkpoint_bundle``) verifiers implement
identically (Phase 3 PR-5, decisions D8 + §10; checkpoint-quorum PR-4
evidence mode for the witness block).

VALID requires the caller's pinned SLH-DSA key, the caller's pinned
anchor (size + root), a carried consistency anchor exactly matching that
pin, and a proof folding from the pinned anchor to the signed root.
Cryptography that verifies without anchoring is UNANCHORED — never
VALID, however many witnesses signed: witness satisfaction never substitutes for
consistency anchoring. VALID_WITNESSED additionally requires the
caller's witness pin to anchor the carried quorum approvals (threshold
met, origin counted, a counted non-origin pinned witness, roster a
subset of ``pinned ∪ {origin}``); with ``require_witness`` anything
short of that on an anchored bundle is WITNESS_UNSATISFIED. Schema v9
is v8 minus the ``ed25519`` block (ADR-0048 step 5 item 2); a
``witness: null`` is quorum ``off``. Superseded v8/v7/v6 bundles are
refused by name as UNANCHORED (``superseded_schema_v8`` / ``_v7`` /
``_v6``, CLI exit 3), never verified under the superseded rules and
never VALID; an ``ed25519`` block injected into a v9 bundle is an
unknown field (MALFORMED, exit 2). The carried anchor and roster are
evidence, not trust. ``signed_at_unix`` is signer-claimed time (Slice 3 H2); no
verdict here shows the key was authorised at that time.

Signature checks shell out to a trusted OpenSSL 3.5+ (SLH-DSA); a
backend failure raises
:class:`~olympus_manifest.slh_dsa.OpenSSLVerificationError`, never a
verdict.
"""

from __future__ import annotations

import json
import math
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from . import checkpoint_quorum_v3 as quorum
from . import checkpoint_v6 as v6
from . import snapshot_tree
from .hashing import b3, length_prefixed

BUNDLE_SCHEMA_V9 = "olympus-checkpoint-bundle/v9"
SUPERSEDED_SCHEMAS = {
    "olympus-checkpoint-bundle/v8": "superseded_schema_v8",
    "olympus-checkpoint-bundle/v7": "superseded_schema_v7",
    "olympus-checkpoint-bundle/v6": "superseded_schema_v6",
}
ROSTER_PIN_DOMAIN = b"OLY:CHECKPOINT:QUORUM:PIN:V1"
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
    # "VALID", "VALID_WITNESSED", "UNANCHORED" or "WITNESS_UNSATISFIED"
    verdict: str
    reason: str | None
    lines: list[str]
    # Verifier-computed witness status: "superseded" (v8/v7/v6 refused
    # by name), "off" (v9
    # witness null), "legacy_oversized_roster", "satisfied" (anchored
    # against the caller's witness pin), "unsatisfied" (pin supplied
    # and not accepting, or approvals count below the threshold) or
    # "unanchored" (no pin, approvals count to the threshold).
    witness_status: str = "superseded"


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
    # 2^64 - 1 has 20 digits: refuse longer strings before int(), which
    # raises a plain ValueError past Python's digit limit.
    if (
        not isinstance(value, str)
        or len(value) > 20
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
    if not m or len(m.group(1)) > 20 or int(m.group(1)) > _U64_MAX:
        return None
    return AnchorPin(size=int(m.group(1)), root=bytes.fromhex(m.group(2)))


def parse_bundle_json(text: str) -> dict:
    """Parse bundle JSON refusing duplicate object keys at any depth.

    Also refused, as MALFORMED before any schema classification (so a
    superseded bundle carrying one is MALFORMED, never UNANCHORED by
    name): the non-JSON constants ``NaN``/``Infinity``/``-Infinity``
    that plain ``json.loads`` accepts, non-finite float tokens such
    as ``1e999``, and lone-surrogate string escapes. The Rust serde
    parser refuses the constants and the surrogate escapes and the
    JS parser refuses the constants, so accepting them here would
    classify the same bundle differently per runtime (audit L11).
    """

    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise _malformed(f'duplicate JSON object key "{key}"')
            obj[key] = value
        return obj

    # Append bits are the only JSON number tokens in the wire schema.
    # int("-0") would otherwise silently turn a noncanonical token into 0.
    def parse_integer(token):
        if token == "-0":
            raise _malformed("append.append_bits entries must be literal 0 or 1")
        return int(token)

    def no_constant(token):
        raise _malformed(f'bundle JSON has non-JSON constant "{token}"')

    def finite_float(token):
        value = float(token)
        if not math.isfinite(value):
            raise _malformed(f'bundle JSON number "{token}" is not finite')
        return value

    try:
        bundle = json.loads(
            text,
            object_pairs_hook=no_duplicates,
            parse_int=parse_integer,
            parse_constant=no_constant,
            parse_float=finite_float,
        )
    except MalformedBundle:
        raise
    except (ValueError, RecursionError) as e:
        raise _malformed(f"bundle JSON: {e}") from e
    if not isinstance(bundle, dict):
        raise _malformed("bundle must be a JSON object")
    _reject_unrepresentable(bundle)
    return bundle


def _reject_unrepresentable(bundle: dict) -> None:
    """Refuse values JSON text cannot represent, anywhere in the bundle.

    Lone-surrogate escapes in keys or string values (``json.loads``
    keeps a lone ``\\ud800`` as a surrogate code point; a valid pair is
    combined into one character) and non-finite floats: serde_json
    refuses the same bytes, so the bundle is MALFORMED here too.
    Cycles and nesting past the JS text parser's depth cap are
    malformed for the same reason — no JSON text encodes them. Runs
    in :func:`verify_bundle` as well as the text parser, so a caller
    handing over an already-parsed object cannot reach a superseded
    UNANCHORED verdict the text path would have refused as MALFORMED.
    """
    def walk(value, depth: int, ancestors: set[int]) -> None:
        if depth > 128:
            raise _malformed("bundle JSON nesting too deep")
        if isinstance(value, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
                raise _malformed(
                    "bundle JSON contains a lone-surrogate string escape"
                )
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise _malformed("bundle JSON number is not finite")
        elif isinstance(value, (dict, list)):
            if id(value) in ancestors:
                raise _malformed("bundle JSON contains a cycle")
            ancestors.add(id(value))
            children = (
                [*value.keys(), *value.values()]
                if isinstance(value, dict)
                else list(value)
            )
            for child in children:
                walk(child, depth + 1, ancestors)
            ancestors.discard(id(value))

    walk(bundle, 0, set())



def roster_pin_id(threshold: int, roster) -> str:
    """Identity of a pinned ``(threshold, roster)`` pair, as named in
    verdicts: BLAKE3 over the pin domain, ``u32be(threshold)`` and each
    roster key length-prefixed, in canonical (sorted, deduplicated)
    order. Not a signature domain."""
    members = sorted(set(roster))
    return b3(
        ROSTER_PIN_DOMAIN
        + struct.pack(">I", threshold)
        + b"".join(length_prefixed(key) for key in members)
    ).hex()


def parse_witness_pin_json(text: str) -> list[bytes]:
    """Parse a witness pin file: exactly ``{"witnesses": ["<128
    lowercase hex>", ...]}``, non-empty. Fail-closed: any deviation
    raises :class:`MalformedBundle` (CLI exit 2)."""
    pin = parse_bundle_json(text)
    _object(pin, "witness pin", ["witnesses"])
    witnesses = pin["witnesses"]
    if not isinstance(witnesses, list) or not witnesses:
        raise _malformed("witness pin witnesses must be a non-empty list")
    return [
        _lower_hex(w, f"witnesses[{i}]", 2 * v6.PUBLIC_KEY_LEN)
        for i, w in enumerate(witnesses)
    ]


@dataclass(frozen=True)
class _Witness:
    threshold: int
    roster: list[bytes]
    approvals: list  # list[quorum.Approval]
    label: str  # producer witness_status


def _parse_witness(value) -> _Witness:
    """Parse a non-null v9 witness block exactly, caps included.

    The roster is sorted and deduplicated, approvals never outnumber
    roster members, and ``legacy_oversized_roster`` holds exactly when
    the roster exceeds the cap — retained evidence, never satisfiable.
    An empty roster appears only with ``unsatisfied`` and no approvals
    (evidence mode configured, no pin yet)."""
    w = _object(
        value, "witness", ["threshold", "roster", "approvals", "witness_status"]
    )
    label = w["witness_status"]
    if label not in ("satisfied", "unsatisfied", "legacy_oversized_roster"):
        raise _malformed(
            'witness.witness_status must be "satisfied", "unsatisfied" '
            'or "legacy_oversized_roster"'
        )
    threshold = _u64_string(w["threshold"], "witness.threshold")
    if threshold < 2 or threshold > 0xFFFFFFFF:
        raise _malformed("witness.threshold must satisfy 2 <= threshold <= 2^32 - 1")
    if not isinstance(w["roster"], list):
        raise _malformed("witness.roster must be a list")
    roster = [
        _lower_hex(k, f"witness.roster[{i}]", 2 * v6.PUBLIC_KEY_LEN)
        for i, k in enumerate(w["roster"])
    ]
    if roster != sorted(set(roster)):
        raise _malformed("witness.roster must be sorted and deduplicated")
    if not isinstance(w["approvals"], list):
        raise _malformed("witness.approvals must be a list")
    if len(w["approvals"]) > len(roster):
        raise _malformed("witness.approvals must not outnumber roster members")
    if len(roster) > quorum.MAX_ROSTER and len(w["approvals"]) > quorum.MAX_ROSTER:
        # Legacy evidence stays within the cap the store enforces.
        raise _malformed(
            f"a legacy witness block carries at most {quorum.MAX_ROSTER} approvals"
        )
    approvals = []
    for i, entry in enumerate(w["approvals"]):
        a = _object(entry, f"witness.approvals[{i}]", ["key_id_hex", "signature_hex"])
        approvals.append(
            quorum.Approval(
                key_id=_lower_hex(a["key_id_hex"], f"witness.approvals[{i}].key_id_hex", 64),
                signature=_lower_hex(
                    a["signature_hex"],
                    f"witness.approvals[{i}].signature_hex",
                    2 * v6.SIGNATURE_LEN,
                ),
            )
        )
    oversized = len(roster) > quorum.MAX_ROSTER
    if oversized != (label == "legacy_oversized_roster"):
        raise _malformed(
            "witness.witness_status legacy_oversized_roster holds exactly "
            f"when the roster exceeds the cap of {quorum.MAX_ROSTER}"
        )
    if not roster:
        if label != "unsatisfied" or approvals:
            raise _malformed(
                "an empty witness roster appears only with unsatisfied "
                "and no approvals"
            )
    elif threshold > len(roster):
        raise _malformed("witness.threshold must not exceed the roster size")
    if roster and len(roster) < 2:
        raise _malformed("witness.roster needs at least two distinct members")
    return _Witness(threshold=threshold, roster=roster, approvals=approvals, label=label)


def verify_bundle(
    bundle: dict,
    pinned_public_key: bytes,
    anchor_pin: AnchorPin | None = None,
    *,
    witness_pin=None,
    require_witness: bool = False,
    openssl: str | Path,
) -> BundleVerdict:
    """Verify a parsed bundle; raise MalformedBundle/InvalidBundle.

    ``witness_pin`` is the caller's trusted witness set (64-byte public
    keys, non-empty when supplied — an empty pin fails closed with
    ``ValueError``, never silently unanchored). ``require_witness``
    makes an anchored bundle short of witness-satisfied
    WITNESS_UNSATISFIED instead of VALID; it never upgrades an
    UNANCHORED bundle."""
    if witness_pin is not None:
        witness_pin = list(witness_pin)
        if not witness_pin or any(
            not isinstance(k, bytes) or len(k) != v6.PUBLIC_KEY_LEN
            for k in witness_pin
        ):
            raise ValueError(
                "witness_pin must be a non-empty set of "
                f"{v6.PUBLIC_KEY_LEN}-byte public keys"
            )
    if not isinstance(bundle, dict):
        raise _malformed("bundle must be a JSON object")
    _reject_unrepresentable(bundle)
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
    # Hard cutover (pre-v1, no dual-acceptance window): superseded
    # schemas are refused by name as UNANCHORED, exit 3 class, without
    # checking their cryptography under the superseded rules.
    if isinstance(schema, str) and schema in SUPERSEDED_SCHEMAS:
        reason = SUPERSEDED_SCHEMAS[schema]
        return BundleVerdict(
            "UNANCHORED",
            reason,
            [
                f"UNANCHORED (superseded schema {schema}: refused by name, "
                f"not verified under superseded rules; witness superseded; {reason})"
            ],
            "superseded",
        )
    if schema != BUNDLE_SCHEMA_V9:
        raise _malformed(f"unsupported bundle schema: {schema!r}")
    # Exact top-level keys: v9 carries a witness block or explicit null
    # and no ``ed25519`` block — an injected one is an unknown field.
    _object(
        bundle,
        "bundle",
        [
            "schema",
            "anchoring",
            "checkpoint",
            "append",
            "digests",
            "pq_signature",
            "anchor_hash",
            "consistency",
            "witness",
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

    h = _object(
        bundle["anchor_hash"], "anchor_hash", ["algorithm", "domain", "value_hex", "recompute_doc"]
    )
    if h["algorithm"] != "BLAKE3" or h["domain"] != "OLY:CHECKPOINT_ANCHOR:V3":
        raise _malformed(
            'anchor_hash must be algorithm "BLAKE3", domain "OLY:CHECKPOINT_ANCHOR:V3"'
        )
    for field, value in (
        ("digests.doc", d["doc"]),
        ("pq_signature.doc", pq["doc"]),
        ("anchor_hash.recompute_doc", h["recompute_doc"]),
    ):
        if not isinstance(value, str):
            raise _malformed(f"{field} must be a string")
    stated_anchor = _lower_hex(h["value_hex"], "anchor_hash.value_hex", 64)

    consistency = None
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

    # Witness evidence: null (off) or an exact block. Parsed (caps and
    # label included) before any signature work.
    witness = None
    if bundle["witness"] is not None:
        witness = _parse_witness(bundle["witness"])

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
    lines.append(
        f"shard {checkpoint.shard_id}, size {checkpoint.size}, "
        f"root {checkpoint.snapshot_root.hex()}, "
        f"signed_at_unix {checkpoint.signed_at_unix} (claimed-time)"
    )

    # [4/5 consistency] Anchoring is decided before the witness verdict:
    # UNANCHORED wins however many witnesses signed. A carried proof
    # that mismatches the pin or does not fold is INVALID outright.
    anchored = False
    unanchored_reason = None
    if consistency is None:
        unanchored_reason = "no_consistency_proof"
    elif anchor_pin is None:
        unanchored_reason = "no_anchor_pin"
    else:
        anchor_size, anchor_root, nodes, digest = consistency
        if anchor_pin.size != anchor_size or anchor_pin.root != anchor_root:
            raise InvalidBundle(
                f"[4/5 consistency] anchor_mismatch: carried anchor size {anchor_size} "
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
            raise InvalidBundle(f"[4/5 consistency] {err.code}: {err}") from err
        anchored = True
        lines.append(
            "OK   [4/5 consistency] proof folds from pinned anchor "
            f"size {anchor_pin.size} root {anchor_pin.root.hex()}"
        )

    # [5/5 witness] The carried roster/approvals are evidence checked
    # against the caller's witness pin. Without one, the count can
    # contradict the producer label but cannot establish trust.
    if witness is None:
        witness_status = "off"
        lines.append("OK   [5/5 witness]    off (quorum not configured)")
    elif witness.label == "legacy_oversized_roster":
        witness_status = "legacy_oversized_roster"
        lines.append(
            f"OK   [5/5 witness]    legacy_oversized_roster (roster "
            f"{len(witness.roster)} over the cap of {quorum.MAX_ROSTER}; "
            "evidence only, never satisfiable; roster pin "
            f"{roster_pin_id(witness.threshold, witness.roster)})"
        )
    elif not witness.roster:
        # Evidence mode configured, no pin yet: nothing carried,
        # nothing can satisfy.
        witness_status = "unsatisfied"
        lines.append(
            f"OK   [5/5 witness]    unsatisfied (threshold "
            f"{witness.threshold}, empty roster, no approvals, roster pin "
            f"{roster_pin_id(witness.threshold, witness.roster)})"
        )
    else:
        pin_id = roster_pin_id(witness.threshold, witness.roster)
        try:
            if witness_pin is not None:
                outcome = quorum.verify_quorum_v3(
                    checkpoint,
                    key_id,
                    witness.threshold,
                    witness.roster,
                    witness.approvals,
                    witness_pin,
                    openssl=openssl,
                )
                counted = outcome.valid_approvals
                witness_status = "satisfied" if outcome.accepts else "unsatisfied"
                detail = (
                    f"counted {counted}/{witness.threshold}, trusted "
                    f"{outcome.trusted_counted}, roster pin {pin_id}"
                    + ("" if outcome.accepts else f", {outcome.rejection or 'threshold_not_met'}")
                )
            else:
                # No pin to anchor against: count (a producer satisfied
                # label must at least count to the threshold), but
                # counting is not acceptance — counted to the threshold
                # is unanchored, below it unsatisfied.
                count = quorum.count_quorum_v3_approvals_unanchored(
                    checkpoint,
                    key_id,
                    witness.threshold,
                    witness.roster,
                    witness.approvals,
                    openssl=openssl,
                )
                counted = count.valid_approvals
                witness_status = (
                    "unanchored" if counted >= witness.threshold else "unsatisfied"
                )
                detail = f"counted {counted}/{witness.threshold}, roster pin {pin_id}"
        except quorum.CheckpointQuorumV3Error as err:
            raise InvalidBundle(f"[5/5 witness] {err.code}: {err}") from err
        if (
            witness.label == "satisfied"
            and counted is not None
            and counted < witness.threshold
        ):
            raise InvalidBundle(
                "[5/5 witness] witness_status_mismatch: producer labels "
                f"the witness satisfied but only {counted} of "
                f"{witness.threshold} approvals count"
            )
        lines.append(f"OK   [5/5 witness]    {witness_status} ({detail})")

    # Verdict ladder: unanchored first, then witnessed, then a required
    # witness short of satisfied, then plain anchored VALID.
    if not anchored:
        note = {
            "no_consistency_proof": "bundle carries no consistency proof",
            "no_anchor_pin": "no anchor pin supplied",
        }[unanchored_reason]
        lines.append(
            f"UNANCHORED (signature valid; {note}; witness {witness_status}; {unanchored_reason})"
        )
        return BundleVerdict("UNANCHORED", unanchored_reason, lines, witness_status)
    anchor_desc = (
        f"signer {key_id.hex()}, shard {checkpoint.shard_id}, "
        f"anchor size {anchor_pin.size} root {anchor_pin.root.hex()}"
    )
    if witness_status == "satisfied":
        lines.append(
            f"VALID_WITNESSED (anchored: {anchor_desc}, witness roster pin "
            f"{roster_pin_id(witness.threshold, witness.roster)})"
        )
        return BundleVerdict("VALID_WITNESSED", None, lines, witness_status)
    if require_witness:
        reason = (
            "witness_required_no_pin"
            if witness_pin is None
            else "witness_required_unsatisfied"
        )
        lines.append(
            f"WITNESS_UNSATISFIED (anchored: {anchor_desc}; witness "
            f"{witness_status}; {reason})"
        )
        return BundleVerdict("WITNESS_UNSATISFIED", reason, lines, witness_status)
    lines.append(f"VALID (anchored: {anchor_desc}; witness {witness_status})")
    return BundleVerdict("VALID", None, lines, witness_status)
