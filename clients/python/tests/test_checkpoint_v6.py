# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""The Python v6 checkpoint port must reproduce every digest in the shared
ADR-0048 step 4 vectors and reach each case's verdict for exactly its pinned
reason code.

Cases decided before the FIPS 205 check (tree paths, key ID, lengths) run
everywhere, against an OpenSSL path that does not exist, which proves they
never reach the signature backend. Cases that need the signature checked run
only when ``OLYMPUS_TEST_OPENSSL`` names an OpenSSL 3.5+ executable.
"""

import json
import os
from pathlib import Path

import pytest
from olympus_manifest import checkpoint_v6 as v6

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "verifiers/test_vectors/checkpoint_v6_vectors.json"
    ).read_text(encoding="utf-8")
)
NO_OPENSSL = "/nonexistent/olympus-test/openssl"
NEEDS_BACKEND = {None, "signature:invalid_signature"}


def checkpoint_of(f):
    return v6.CheckpointV6(
        shard_id=f["shard_id"],
        snapshot_root=bytes.fromhex(f["snapshot_root"]),
        size=f["size"],
        signed_at_unix=f["signed_at_unix"],
        prior_root=bytes.fromhex(f["prior_root"]),
        blake3_smt_root=bytes.fromhex(f["blake3_smt_root"]),
    )


def test_base_digests_key_id_message_and_anchor():
    base = VECTORS["base"]
    assert VECTORS["suite"] == v6.PQ_SUITE
    assert VECTORS["domains"] == {
        "smt_root": v6.SMT_ROOT_DOMAIN_V2.decode(),
        "transition": v6.TRANSITION_DOMAIN_V2.decode(),
    }
    cp = checkpoint_of(base)
    d = v6.digests(cp)
    assert d.statement.hex() == VECTORS["digests"]["statement"]
    assert d.transition.hex() == VECTORS["digests"]["transition"]
    assert d.smt_root.hex() == VECTORS["digests"]["smt_root"]
    assert v6.key_id(bytes.fromhex(base["trusted_public_key"])).hex() == base["key_id"]
    key = bytes.fromhex(base["key_id"])
    assert v6.pq_message(key, d).hex() == VECTORS["digests"]["pq_message"]
    signature = bytes.fromhex(base["signature"])
    assert v6.anchor_hash(cp, key, signature).hex() == VECTORS["digests"]["anchor_hash"]


def mutate(fields, m):
    out = json.loads(json.dumps(fields))
    if "set" in m:
        out[m["set"]] = m["value"]
    elif "flip" in m:
        raw = bytearray.fromhex(out[m["flip"]])
        raw[m["byte"]] ^= 0x01
        out[m["flip"]] = raw.hex()
    elif "truncate" in m:
        out[m["truncate"]] = out[m["truncate"]][: 2 * m["bytes"]]
    else:
        raise AssertionError(f"unknown mutation {m}")
    return out


def run(kind, f, openssl):
    cp = checkpoint_of(f)
    pk = bytes.fromhex(f["trusted_public_key"])
    kid = bytes.fromhex(f["key_id"])
    sig = bytes.fromhex(f["signature"])
    if kind == "checkpoint":
        v6.verify_checkpoint(
            cp,
            bytes.fromhex(f["append_leaf"]),
            [bytes.fromhex(s) for s in f["append_siblings"]],
            f["append_bits"],
            pk,
            kid,
            sig,
            openssl=openssl,
        )
    elif kind == "record":
        v6.verify_record(
            cp,
            bytes.fromhex(f["record_leaf"]),
            [bytes.fromhex(s) for s in f["record_siblings"]],
            f["record_bits"],
            f["record_index"],
            pk,
            kid,
            sig,
            openssl=openssl,
        )
    else:
        raise AssertionError(f"unknown case kind {kind}")


@pytest.mark.parametrize(
    "case", VECTORS["cases"], ids=[c["note"] for c in VECTORS["cases"]]
)
def test_shared_case(case):
    fields = VECTORS["base"]
    for m in case["mutations"]:
        fields = mutate(fields, m)
    if case["expect_error"] in NEEDS_BACKEND:
        openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
        if not openssl:
            pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    else:
        openssl = NO_OPENSSL
    if case["expect_valid"]:
        assert case["expect_error"] is None
        run(case["kind"], fields, openssl)
    else:
        with pytest.raises(v6.CheckpointV6Error) as excinfo:
            run(case["kind"], fields, openssl)
        assert excinfo.value.code == case["expect_error"], case["note"]


@pytest.mark.parametrize("kind", ["checkpoint", "record"])
@pytest.mark.parametrize("size", [-1, 1 << 64])
def test_out_of_domain_size_is_malformed_not_a_tree_verdict(kind, size):
    # Differential corpus N13-size-negative / N13-size-over-u64: a size outside
    # the u64 domain is malformed (a plain ValueError, as the Rust verifier
    # refuses it at u64 decode), never append:index_mismatch or
    # record:size_too_large, and it is refused before the signature backend.
    fields = dict(VECTORS["base"], size=size)
    with pytest.raises(ValueError, match="not a u64") as excinfo:
        run(kind, fields, NO_OPENSSL)
    assert not isinstance(excinfo.value, v6.CheckpointV6Error)
