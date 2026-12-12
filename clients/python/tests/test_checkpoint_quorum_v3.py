# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""The Python port must reproduce the shared ``OLY:CHECKPOINT:QUORUM:V3``
vectors: the base approval digest rebuilt from its framing, and every case's
verdict (approval count, or the pinned error code) after the case's mutations.

Error cases are decided before any signature check, so they run everywhere
against an OpenSSL path that does not exist. Counting cases verify signatures
and run only when ``OLYMPUS_TEST_OPENSSL`` names an OpenSSL 3.5+ executable.
"""

import copy
import json
import os
import struct
from pathlib import Path

import pytest

from olympus_manifest import checkpoint_quorum_v3 as q
from olympus_manifest import checkpoint_v6 as v6
from olympus_manifest.hashing import b3, length_prefixed

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "verifiers/test_vectors/checkpoint_quorum_v3_vectors.json"
    ).read_text(encoding="utf-8")
)
NO_OPENSSL = "/nonexistent/olympus-test/openssl"


def checkpoint_of(f):
    return v6.CheckpointV6(
        shard_id=f["shard_id"],
        snapshot_root=bytes.fromhex(f["snapshot_root"]),
        size=f["size"],
        signed_at_unix=f["signed_at_unix"],
        prior_root=bytes.fromhex(f["prior_root"]),
        blake3_smt_root=bytes.fromhex(f["blake3_smt_root"]),
    )


def _slot(root, dotted):
    *keys, last = dotted.split(".")
    parent = root
    for k in keys:
        parent = parent[int(k)] if isinstance(parent, list) else parent[k]
    return parent, int(last) if isinstance(parent, list) else last


def apply(base, mutations):
    """The generator's mutation language: set / flip / truncate / copy."""
    out = copy.deepcopy(base)
    for m in mutations:
        if "set" in m:
            parent, key = _slot(out, m["set"])
            parent[key] = copy.deepcopy(m["value"])
        elif "flip" in m:
            parent, key = _slot(out, m["flip"])
            raw = bytearray.fromhex(parent[key])
            raw[m["byte"]] ^= 1
            parent[key] = raw.hex()
        elif "truncate" in m:
            parent, key = _slot(out, m["truncate"])
            parent[key] = bytes.fromhex(parent[key])[: m["bytes"]].hex()
        elif "copy" in m:
            src, skey = _slot(out, m["copy"])
            dst, dkey = _slot(out, m["to"])
            dst[dkey] = copy.deepcopy(src[skey])
        else:
            raise AssertionError(f"unknown mutation {m}")
    return out


def run(f, openssl, mode="offline"):
    approvals = [
        q.Approval(bytes.fromhex(a["key_id"]), bytes.fromhex(a["signature"]))
        for a in f["approvals"]
    ]
    trusted = [bytes.fromhex(k) for k in f.get("trusted_witnesses", [])]
    if mode == "federation":
        return q.verify_quorum_v3_federation(
            checkpoint_of(f),
            bytes.fromhex(f["origin_key_id"]),
            f["threshold"],
            [bytes.fromhex(k) for k in f["roster"]],
            approvals,
            trusted,
            [bytes.fromhex(k) for k in f["pinned_roster"]],
            openssl=openssl,
        )
    return q.verify_quorum_v3(
        checkpoint_of(f),
        bytes.fromhex(f["origin_key_id"]),
        f["threshold"],
        [bytes.fromhex(k) for k in f["roster"]],
        approvals,
        trusted,
        openssl=openssl,
    )


def test_base_approval_digest_from_framing():
    base = VECTORS["base"]
    assert VECTORS["suite"] == v6.PQ_SUITE
    assert VECTORS["domain"].encode() == q.QUORUM_DOMAIN_V3
    roster = sorted(bytes.fromhex(k) for k in base["roster"])
    origin = bytes.fromhex(base["origin_key_id"])
    # Rebuilt here from the framing, not through quorum_v3_message, so the
    # test checks the layout rather than agreement with the module.
    preimage = (
        VECTORS["domain"].encode()
        + v6.pq_message(origin, v6.digests(checkpoint_of(base)))
        + struct.pack(">I", base["threshold"])
        + struct.pack(">I", len(roster))
        + b"".join(
            length_prefixed(VECTORS["suite"].encode()) + length_prefixed(k)
            for k in roster
        )
    )
    assert b3(preimage).hex() == base["approval_digest"]
    message = q.quorum_v3_message(
        checkpoint_of(base), origin, base["threshold"], roster
    )
    assert message.hex() == base["approval_digest"]
    ids = {v6.key_id(k).hex() for k in roster}
    assert {a["key_id"] for a in base["approvals"]} <= ids


@pytest.mark.parametrize(
    "case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]]
)
def test_shared_case(case):
    fields = apply(VECTORS["base"], case["mutations"])
    if "expect_error" in case:
        with pytest.raises(q.CheckpointQuorumV3Error) as excinfo:
            run(fields, NO_OPENSSL, case["mode"])
        assert excinfo.value.code == case["expect_error"], case["why"]
        return
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    out = run(fields, openssl, case["mode"])
    assert out.valid_approvals == case["expect_valid_approvals"], case["why"]
    assert out.threshold_met == case["expect_satisfied"], case["why"]
    assert out.origin_approved == case["expect_origin_approved"], case["name"]
    assert out.trusted_counted == case["expect_trusted_counted"], case["name"]
    assert out.anchored == case["expect_anchored"], case["name"]
    assert out.accepts == case["expect_accepts"], case["name"]
    assert out.rejection == case["expect_rejection"], case["name"]
    assert out.duplicate_approvals == case["expect_duplicate_approvals"], case["why"]
    assert out.not_checked == case["expect_not_checked"], case["why"]
    assert out.threshold == fields["threshold"]
