# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Checkpoint v6 differential corpus, Python leg (Layer A).

Runs every locked Layer A fixture of
``verifiers/test_vectors/checkpoint_v6_differential/`` through
``olympus_manifest.checkpoint_v6`` and asserts the manifest's verdict and
reason code, so the JavaScript, Rust and Python verifiers are held to one
expectation record in CI rather than by a one-off manual run.

The corpus is produced by the JavaScript generator, so this test reads a
pre-generated directory from ``OLYMPUS_DIFFERENTIAL_CORPUS_DIR`` and skips
when it is unset. Accepting fixtures need the live SLH-DSA backend, so it
also needs ``OLYMPUS_TEST_OPENSSL`` (OpenSSL 3.5+). CI's differential job
sets both.

Verdicts: :class:`CheckpointV6Error` is ``REJECT`` with its ``code``; any
other exception, including a field that does not decode, is ``MALFORMED``;
success is ``ACCEPT``.
"""

import hashlib
import json
import os
from pathlib import Path

import pytest
from olympus_manifest import checkpoint_v6 as v6

CORPUS_DIR = Path(__file__).resolve().parents[3] / (
    "verifiers/test_vectors/checkpoint_v6_differential"
)
MANIFEST = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))


def _run(kind, f, openssl):
    cp = v6.CheckpointV6(
        shard_id=f["shard_id"],
        snapshot_root=bytes.fromhex(f["snapshot_root"]),
        size=int(f["size"]),
        signed_at_unix=int(f["signed_at_unix"]),
        prior_root=bytes.fromhex(f["prior_root"]),
        blake3_smt_root=bytes.fromhex(f["blake3_smt_root"]),
    )
    pk = bytes.fromhex(f["trusted_public_key"])
    kid = bytes.fromhex(f["key_id"])
    sig = bytes.fromhex(f["signature"])
    if kind == "record":
        v6.verify_record(
            cp,
            bytes.fromhex(f["record_leaf"]),
            [bytes.fromhex(s) for s in f["record_siblings"]],
            f["record_bits"],
            int(f["record_index"]),
            pk,
            kid,
            sig,
            openssl=openssl,
        )
    elif kind == "checkpoint":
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
    else:
        raise AssertionError(f"unknown fixture kind {kind}")


def _verdict(kind, fields, openssl):
    try:
        _run(kind, fields, openssl)
    except v6.CheckpointV6Error as e:
        return "REJECT", e.code
    except Exception as e:  # noqa: BLE001 - every other failure is MALFORMED
        return "MALFORMED", f"{type(e).__name__}: {e}"
    return "ACCEPT", None


def test_layer_a_python_verdicts_match_the_manifest():
    corpus_dir = os.environ.get("OLYMPUS_DIFFERENTIAL_CORPUS_DIR")
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not corpus_dir or not openssl:
        pytest.skip(
            "set OLYMPUS_DIFFERENTIAL_CORPUS_DIR (generated corpus) and "
            "OLYMPUS_TEST_OPENSSL (OpenSSL 3.5+) to run the differential leg"
        )
    raw = (Path(corpus_dir) / "corpus_a.json").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == MANIFEST["generated_corpus"]["corpus_a"]["sha256"]
    ), "corpus_a.json does not match the manifest SHA-256"
    corpus = json.loads(raw)
    expected = {f["id"]: f for f in MANIFEST["fixtures"]}
    assert len(corpus["fixtures"]) == 69, "Layer A fixture count"

    failures = []
    asserted = 0
    for fx in corpus["fixtures"]:
        exp = expected[fx["id"]]
        assert exp["layer"] == "A", fx["id"]
        if exp["status"] != "locked" or "python" not in exp["runtimes"]:
            continue
        verdict, code = _verdict(fx["kind"], fx["fields"], openssl)
        want = exp["expect"]
        code_ok = want["verdict"] != "REJECT" or not want["code"] or code == want["code"]
        if verdict != want["verdict"] or not code_ok:
            failures.append(
                f"{fx['id']}: got {verdict} {code!r}, "
                f"want {want['verdict']} {want['code']!r}"
            )
        asserted += 1
    assert not failures, "Python leg diverges:\n" + "\n".join(failures)
    # Every Layer A fixture is three-runtime today; a drop means fixtures
    # were silently excluded.
    assert asserted == 69
