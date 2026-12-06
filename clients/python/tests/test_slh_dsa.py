# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

import json
import os
import subprocess
from pathlib import Path

import pytest

from olympus_manifest.slh_dsa import (
    OpenSSLVerificationError,
    verify_checkpoint_pq,
    verify_slh_dsa_sha2_256s,
)

VECTOR_PATH = (
    Path(__file__).resolve().parents[3]
    / "verifiers/test_vectors/slh_dsa_sha2_256s_vectors.json"
)


def flip_first_byte(value):
    return bytes([value[0] ^ 1]) + value[1:]


@pytest.mark.parametrize("name", ["nist", "hybrid"])
def test_openssl_shared_vectors(name):
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))[name]
    leg = vector if name == "nist" else next(
        leg for leg in vector["envelope"]["signatures"] if leg["algorithm"] == "slh-dsa-sha2-256s"
    )
    key = bytes.fromhex(leg["public_key"])
    message = bytes.fromhex(vector["message"])
    signature = bytes.fromhex(leg["signature"])
    context = bytes.fromhex(vector["context"])

    assert verify_slh_dsa_sha2_256s(key, message, signature, context, openssl=openssl)
    for field, args in {
        "key": (flip_first_byte(key), message, signature, context),
        "message": (key, flip_first_byte(message), signature, context),
        "signature": (key, message, flip_first_byte(signature), context),
        "context": (key, message, signature, flip_first_byte(context)),
        "empty context": (key, message, signature, b""),
    }.items():
        assert verify_slh_dsa_sha2_256s(*args, openssl=openssl) is False, field


@pytest.mark.parametrize(
    ("key", "message", "signature", "context", "error"),
    [
        (b"", b"m", bytes(29_792), b"c", "public key must be 64 bytes"),
        (bytes(64), "m", bytes(29_792), b"c", "message must be nonempty bytes"),
        (bytes(64), b"", bytes(29_792), b"c", "message must be nonempty bytes"),
        (bytes(64), b"m", bytes(29_791), b"c", "signature must be 29792 bytes"),
        (bytes(64), b"m", bytes(29_793), b"c", "signature must be 29792 bytes"),
        (bytes(64), b"m", bytes(29_792), bytes(256), "context must be at most 255 bytes"),
    ],
)
def test_malformed_input_rejected_before_backend(key, message, signature, context, error):
    with pytest.raises(ValueError, match=error):
        verify_slh_dsa_sha2_256s(key, message, signature, context, openssl="openssl")


def test_checkpoint_shared_vector():
    vector = json.loads(VECTOR_PATH.with_name("checkpoint_pq_v1.json").read_text(encoding="utf-8"))
    key = bytes.fromhex(vector["public_key_hex"])
    key_id = bytes.fromhex(vector["key_id_hex"])
    signature = bytes.fromhex(vector["signature_hex"])
    digests = {
        "statement": bytes.fromhex(vector["statement_v2_digest_hex"]),
        "transition": bytes.fromhex(vector["transition_digest_hex"]),
        "smt_root": bytes.fromhex(vector["smt_root_digest_hex"]),
    }
    # openssl="" proves the rejection comes from the key-ID guard: it fires
    # before any backend call, so an invalid executable is never reached.
    assert not verify_checkpoint_pq(
        key, flip_first_byte(key_id), signature, **digests, openssl=""
    ), "a key ID that is not the hash of the public key must be rejected"
    with pytest.raises(ValueError, match="29792 bytes"):
        verify_checkpoint_pq(key, key_id, b"", **digests, openssl="")

    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    assert verify_checkpoint_pq(key, key_id, signature, **digests, openssl=openssl)
    changed = {**digests, "statement": flip_first_byte(digests["statement"])}
    assert not verify_checkpoint_pq(
        key, key_id, signature, **changed, openssl=openssl
    ), "a changed statement digest must not verify"


def test_relative_executable_rejected():
    with pytest.raises(ValueError, match="path must be absolute"):
        verify_slh_dsa_sha2_256s(bytes(64), b"m", bytes(29_792), b"c", openssl="openssl")


def test_missing_executable_is_backend_failure(tmp_path):
    with pytest.raises(OpenSSLVerificationError, match="Could not run OpenSSL"):
        verify_slh_dsa_sha2_256s(
            bytes(64), b"m", bytes(29_792), b"c", openssl=tmp_path / "missing-openssl"
        )


def test_backend_failure_is_distinct_from_invalid_signature(monkeypatch, tmp_path):
    def fail(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, b"", b"unsupported algorithm")

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(OpenSSLVerificationError, match="exit 1"):
        verify_slh_dsa_sha2_256s(
            bytes(64), b"m", bytes(29_792), b"c", openssl=tmp_path / "openssl"
        )
