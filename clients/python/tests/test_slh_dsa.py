# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

import json
import os
import subprocess
from pathlib import Path

import pytest

from olympus_manifest.slh_dsa import (
    OpenSSLVerificationError,
    _openssl_env,
    verify_checkpoint_pq,
    verify_ed25519,
    verify_slh_dsa_sha2_256s,
)

VECTOR_PATH = (
    Path(__file__).resolve().parents[3]
    / "verifiers/test_vectors/slh_dsa_sha2_256s_vectors.json"
)


def flip_first_byte(value):
    return bytes([value[0] ^ 1]) + value[1:]


@pytest.mark.parametrize("name", ["nist", "hybrid", "pq_only"])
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


def test_sbt_pq_shared_vector():
    from olympus_manifest.slh_dsa import (
        sbt_pq_issue_message,
        sbt_pq_key_id,
        sbt_pq_revoke_message,
        SbtQuorumApproval,
        SbtQuorumPolicy,
        sbt_quorum_v3_message,
        verify_sbt_issue_pq,
        verify_sbt_quorum_v3,
        verify_sbt_revoke_pq,
    )

    v = json.loads(VECTOR_PATH.with_name("sbt_pq_v2.json").read_text(encoding="utf-8"))
    key = bytes.fromhex(v["issuer_public_key_hex"])
    key_id = bytes.fromhex(v["issuer_key_id_hex"])
    commit_id = bytes.fromhex(v["commit_id_hex"])
    at = v["revoke"]["revoked_at_unix"]
    assert sbt_pq_key_id(key) == key_id
    # Audit M8: V2 statements bind the quorum policy, stated explicitly.
    non_quorum = SbtQuorumPolicy.not_required()
    quorum_policy = SbtQuorumPolicy.required(
        v["issue_quorum"]["threshold"],
        [bytes.fromhex(k) for k in v["issue_quorum"]["canonical_roster_hex"]],
    )
    assert (
        sbt_pq_issue_message(key_id, commit_id, non_quorum).hex()
        == v["issue"]["digest_hex"]
    )
    assert (
        sbt_pq_issue_message(key_id, commit_id, quorum_policy).hex()
        == v["issue_quorum"]["digest_hex"]
    )
    # Downgrade/graft digests differ from both genuine statements.
    assert (
        sbt_pq_issue_message(key_id, commit_id, non_quorum).hex()
        != v["issue_quorum"]["digest_hex"]
    )
    assert (
        sbt_pq_revoke_message(key_id, commit_id, at, quorum_policy).hex()
        == v["revoke"]["digest_hex"]
    )
    assert (
        sbt_pq_revoke_message(key_id, commit_id, at + 1, quorum_policy).hex()
        != v["revoke"]["digest_hex"]
    )
    assert (
        sbt_pq_revoke_message(key_id, commit_id, at, non_quorum).hex()
        != v["revoke"]["digest_hex"]
    )
    with pytest.raises(ValueError, match="stated explicitly"):
        sbt_pq_issue_message(key_id, commit_id, None)
    with pytest.raises(ValueError, match="outside"):
        sbt_pq_issue_message(
            key_id, commit_id, SbtQuorumPolicy.required(1, quorum_policy.roster)
        )

    q = v["quorum"]
    roster = [bytes.fromhex(k) for k in q["canonical_roster_hex"]]
    assert sbt_quorum_v3_message(commit_id, q["threshold"], roster).hex() == q["digest_hex"]
    shuffled = list(reversed(roster)) + [roster[0]]
    assert sbt_quorum_v3_message(commit_id, q["threshold"], shuffled).hex() == q["digest_hex"]
    with pytest.raises(ValueError, match="outside"):
        sbt_quorum_v3_message(commit_id, 1, roster)
    with pytest.raises(ValueError, match="two distinct"):
        sbt_quorum_v3_message(commit_id, 2, [roster[0], roster[0]])
    roster10 = [bytes([i]) * 64 for i in range(10)]
    assert sbt_quorum_v3_message(commit_id, 10, roster10)
    with pytest.raises(ValueError, match="over the maximum of 10"):
        sbt_quorum_v3_message(commit_id, 2, [*roster10, bytes([10]) * 64])
    approvals = [
        SbtQuorumApproval(
            bytes.fromhex(a["key_id_hex"]), bytes.fromhex(a["signature_hex"])
        )
        for a in q["approvals"]
    ]
    issuer = next(
        member
        for member in roster
        if any(sbt_pq_key_id(member) == a.key_id for a in approvals)
    )
    non_approver = next(
        member
        for member in roster
        if all(sbt_pq_key_id(member) != a.key_id for a in approvals)
    )
    # Caps and the empty-trust refusal fire before OpenSSL: openssl="" is not
    # an absolute path, so reaching the backend would raise a different error.
    with pytest.raises(ValueError, match="non-empty trusted-issuer"):
        verify_sbt_quorum_v3(
            commit_id, q["threshold"], roster, approvals, [], openssl=""
        )
    with pytest.raises(ValueError, match="presents 4 approvals for a roster of 3"):
        verify_sbt_quorum_v3(
            commit_id,
            q["threshold"],
            roster,
            [*approvals, *approvals],
            [issuer],
            openssl="",
        )

    issued = bytes.fromhex(v["issue"]["signature_hex"])
    issued_quorum = bytes.fromhex(v["issue_quorum"]["signature_hex"])
    revoked = bytes.fromhex(v["revoke"]["signature_hex"])
    # The key-ID guard fires before any backend call. openssl="" is not an
    # absolute path, so reaching the backend raises: the control below shows
    # that, and the guarded call returning False shows it never got there.
    with pytest.raises(ValueError, match="must be absolute"):
        verify_sbt_issue_pq(
            key, key_id, issued, commit_id=commit_id, policy=non_quorum, openssl=""
        )
    assert not verify_sbt_issue_pq(
        key,
        flip_first_byte(key_id),
        issued,
        commit_id=commit_id,
        policy=non_quorum,
        openssl="",
    )

    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    assert verify_sbt_issue_pq(
        key, key_id, issued, commit_id=commit_id, policy=non_quorum, openssl=openssl
    )
    assert verify_sbt_issue_pq(
        key, key_id, issued_quorum, commit_id=commit_id, policy=quorum_policy, openssl=openssl
    )
    # Downgrade and graft: each genuine signature fails under the other policy.
    assert not verify_sbt_issue_pq(
        key, key_id, issued_quorum, commit_id=commit_id, policy=non_quorum, openssl=openssl
    )
    assert not verify_sbt_issue_pq(
        key, key_id, issued, commit_id=commit_id, policy=quorum_policy, openssl=openssl
    )
    assert verify_sbt_revoke_pq(
        key,
        key_id,
        revoked,
        commit_id=commit_id,
        revoked_at_unix=at,
        policy=quorum_policy,
        openssl=openssl,
    )
    assert not verify_sbt_revoke_pq(
        key,
        key_id,
        revoked,
        commit_id=commit_id,
        revoked_at_unix=at,
        policy=non_quorum,
        openssl=openssl,
    )
    # The key ID matches below, so only the signature check can reject: the
    # revoke signature is not an issue signature, and its time is bound.
    assert not verify_sbt_issue_pq(
        key, key_id, revoked, commit_id=commit_id, policy=quorum_policy, openssl=openssl
    )
    assert not verify_sbt_revoke_pq(
        key,
        key_id,
        revoked,
        commit_id=commit_id,
        revoked_at_unix=at + 1,
        policy=quorum_policy,
        openssl=openssl,
    )
    outcome = verify_sbt_quorum_v3(
        commit_id, q["threshold"], roster, approvals, [issuer], openssl=openssl
    )
    assert outcome.valid_approvals == 2
    assert outcome.satisfied and outcome.issuer_anchored and outcome.accepted
    unanchored = verify_sbt_quorum_v3(
        commit_id, q["threshold"], roster, approvals, [non_approver], openssl=openssl
    )
    assert unanchored.satisfied
    assert not unanchored.issuer_anchored
    assert not unanchored.accepted


# Audit M10: the OpenSSL child must not inherit the ambient environment
# or working directory; an absolute executable path alone does not stop
# OPENSSL_CONF/provider/loader variables from choosing the code or
# configuration that decides a verdict.
_POISONED_ENV = {
    "OPENSSL_CONF": "/tmp/evil.cnf",
    "OPENSSL_CONF_INCLUDE": "/tmp/evil-include",
    "OPENSSL_MODULES": "/tmp/evil-modules",
    "OPENSSL_ENGINES": "/tmp/evil-engines",
    "LD_PRELOAD": "/tmp/evil.so",
    "LD_LIBRARY_PATH": "/tmp/evil-lib",
    "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
    "DYLD_LIBRARY_PATH": "/tmp/evil-lib",
    "LIBPATH": "/tmp/evil-lib",
    "SHLIB_PATH": "/tmp/evil-lib",
    "RANDFILE": "/tmp/evil.rnd",
    "SSL_CERT_FILE": "/tmp/evil-ca.pem",
    "SSL_CERT_DIR": "/tmp/evil-ca",
    "HOME": "/tmp/evil-home",
    "PATH": "/tmp/evil-bin",
    "LANG": "xx_YY.UTF-8",
    "LC_ALL": "xx_YY.UTF-8",
}

_EVIL_OPENSSL_CONF = """\
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
evil = evil_sect
[evil_sect]
module = /tmp/evil-provider.so
activate = 1
"""


def _poison_parent_env(monkeypatch, tmp_path):
    evil_conf = tmp_path / "evil.cnf"
    evil_conf.write_text(_EVIL_OPENSSL_CONF, encoding="utf-8")
    for name, value in _POISONED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("OPENSSL_CONF", str(evil_conf))
    monkeypatch.setenv("OPENSSL_MODULES", str(tmp_path / "no-modules"))
    monkeypatch.setenv("OPENSSL_ENGINES", str(tmp_path / "no-engines"))
    # A caller cwd an attacker could plant relative config/modules in.
    monkeypatch.chdir(tmp_path)
    return evil_conf


def _clean_child_env():
    env = {"LANG": "C", "LC_ALL": "C"}
    for name in ("SystemRoot", "WINDIR"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _assert_poison_is_potent(openssl, evil_conf):
    """Positive control: the poison really does alter this OpenSSL.

    Run directly with the evil config, the default provider is not
    activated; with a clean environment it is. Without this control, the
    poisoned-verification tests below could pass vacuously on a binary
    that ignores OPENSSL_CONF.
    """
    clean = subprocess.run(
        [openssl, "list", "-providers"],
        capture_output=True,
        timeout=10,
        env=_clean_child_env(),
    )
    poisoned = subprocess.run(
        [openssl, "list", "-providers"],
        capture_output=True,
        timeout=10,
        env={**_clean_child_env(), "OPENSSL_CONF": str(evil_conf)},
    )
    assert b"default" in clean.stdout
    assert b"default" not in poisoned.stdout


def test_openssl_env_is_an_allowlist():
    env = _openssl_env({**_POISONED_ENV, "systemroot": "C:\\Windows", "WINDIR": "C:\\Windows"})
    for name in _POISONED_ENV:
        if name not in ("LANG", "LC_ALL"):
            assert name not in env, name
    assert env["LANG"] == "C"
    assert env["LC_ALL"] == "C"
    if os.name == "nt":
        assert env == {
            "LANG": "C",
            "LC_ALL": "C",
            "SystemRoot": "C:\\Windows",
            "WINDIR": "C:\\Windows",
        }
    else:
        assert env == {"LANG": "C", "LC_ALL": "C"}


def test_openssl_invocations_use_controlled_env_and_cwd(monkeypatch, tmp_path):
    _poison_parent_env(monkeypatch, tmp_path)
    calls = []

    def capture(command, **kwargs):
        calls.append((command, kwargs, Path(kwargs["cwd"]).is_dir()))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", capture)
    assert verify_slh_dsa_sha2_256s(
        bytes(64), b"m", bytes(29_792), b"c", openssl=tmp_path / "openssl"
    )
    assert verify_ed25519(bytes(32), b"m", bytes(64), openssl=tmp_path / "openssl")
    assert len(calls) == 2
    for _command, kwargs, cwd_existed in calls:
        assert set(kwargs["env"]) <= {"LANG", "LC_ALL", "SystemRoot", "WINDIR"}
        assert kwargs["env"]["LANG"] == "C"
        assert kwargs["env"]["LC_ALL"] == "C"
        # Controlled cwd: the fresh per-call temp dir, never the
        # (poisoned) caller cwd.
        assert cwd_existed
        assert Path(kwargs["cwd"]).name.startswith("olympus-")
        assert Path(kwargs["cwd"]) != tmp_path


def test_poisoned_environment_cannot_alter_slh_dsa_verification(monkeypatch, tmp_path):
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))["nist"]
    key = bytes.fromhex(vector["public_key"])
    message = bytes.fromhex(vector["message"])
    signature = bytes.fromhex(vector["signature"])
    context = bytes.fromhex(vector["context"])

    clean_valid = verify_slh_dsa_sha2_256s(key, message, signature, context, openssl=openssl)
    clean_invalid = verify_slh_dsa_sha2_256s(
        key, flip_first_byte(message), signature, context, openssl=openssl
    )
    assert clean_valid is True
    assert clean_invalid is False

    evil_conf = _poison_parent_env(monkeypatch, tmp_path)
    _assert_poison_is_potent(openssl, evil_conf)
    # Same verdicts, same outcome class: the invalid signature is still
    # a plain False (not a backend error), the valid one still True.
    assert (
        verify_slh_dsa_sha2_256s(key, message, signature, context, openssl=openssl)
        is clean_valid
    )
    assert (
        verify_slh_dsa_sha2_256s(
            key, flip_first_byte(message), signature, context, openssl=openssl
        )
        is clean_invalid
    )


def test_poisoned_environment_cannot_alter_ed25519_verification(monkeypatch, tmp_path):
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    # Generate the fixture with the trusted binary under a clean
    # environment, before poisoning the parent.
    key_file = tmp_path / "key.pem"
    message_file = tmp_path / "message.bin"
    signature_file = tmp_path / "signature.bin"
    message_file.write_bytes(b"olympus ed25519 poison test")
    for command in (
        [openssl, "genpkey", "-algorithm", "ED25519", "-out", str(key_file)],
        [
            openssl,
            "pkey",
            "-in",
            str(key_file),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            str(tmp_path / "key.der"),
        ],
        [
            openssl,
            "pkeyutl",
            "-sign",
            "-inkey",
            str(key_file),
            "-rawin",
            "-in",
            str(message_file),
            "-out",
            str(signature_file),
        ],
    ):
        subprocess.run(
            command, check=True, capture_output=True, timeout=10, env=_clean_child_env()
        )
    public_key = (tmp_path / "key.der").read_bytes()[-32:]
    message = message_file.read_bytes()
    signature = signature_file.read_bytes()

    clean_valid = verify_ed25519(public_key, message, signature, openssl=openssl)
    clean_invalid = verify_ed25519(
        public_key, flip_first_byte(message), signature, openssl=openssl
    )
    assert clean_valid is True
    assert clean_invalid is False

    evil_conf = _poison_parent_env(monkeypatch, tmp_path)
    _assert_poison_is_potent(openssl, evil_conf)
    assert verify_ed25519(public_key, message, signature, openssl=openssl) is clean_valid
    assert (
        verify_ed25519(public_key, flip_first_byte(message), signature, openssl=openssl)
        is clean_invalid
    )


def test_revocation_epoch_shared_vector():
    """ADR-0052: epoch digest + anchored absence/membership folds match the
    Rust vector unconditionally; judge verdicts need OpenSSL 3.5+."""
    from olympus_manifest import smt
    from olympus_manifest.slh_dsa import (
        REVOCATION_SHARD_ID,
        SbtRevocationEpoch,
        SbtRevocationPin,
        judge_sbt_revocation,
        sbt_revocation_epoch_message,
    )

    v = json.loads(
        VECTOR_PATH.with_name("sbt_revocation_epoch_v1.json").read_text(encoding="utf-8")
    )
    key = bytes.fromhex(v["issuer_public_key_hex"])
    key_id = bytes.fromhex(v["issuer_key_id_hex"])

    def epoch_of(e):
        return SbtRevocationEpoch(
            epoch=e["epoch"],
            prev_epoch_digest=bytes.fromhex(e["prev_epoch_digest_hex"]),
            set_root=bytes.fromhex(e["set_root_hex"]),
            revoked_count=e["revoked_count"],
            issued_at_unix=e["issued_at_unix"],
        )

    genesis, epoch1 = epoch_of(v["genesis"]), epoch_of(v["epoch1"])
    assert sbt_revocation_epoch_message(key_id, genesis).hex() == v["genesis"]["digest_hex"]
    assert sbt_revocation_epoch_message(key_id, epoch1).hex() == v["epoch1"]["digest_hex"]
    assert epoch1.prev_epoch_digest.hex() == v["genesis"]["digest_hex"]

    def proof_of(p):
        out = {"kind": p["kind"], "key": bytes.fromhex(p["leaf_position_hex"]),
               "siblings": [bytes.fromhex(s) for s in p["siblings_hex"]],
               "root_hash": bytes.fromhex(p["root_hash_hex"])}
        if p["kind"] == "existence":
            out.update(value_hash=bytes.fromhex(p["value_hash_hex"]),
                       shard_id=p["shard_id"], parser_id=p["parser_id"],
                       canonical_parser_version=p["canonical_parser_version"],
                       model_hash=p["model_hash"])
        return out

    absence, membership = proof_of(v["absence_proof"]), proof_of(v["membership_proof"])
    fields = {k: absence[k] for k in absence if k != "kind"}
    assert smt.verify_nonexistence_against_shard_root(
        fields, REVOCATION_SHARD_ID, epoch1.set_root
    )
    fields = {k: membership[k] for k in membership if k != "kind"}
    assert smt.verify_existence_against_shard_root(
        fields, REVOCATION_SHARD_ID, epoch1.set_root
    )

    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    live = bytes.fromhex(v["live_commit_id_hex"])
    revoked = bytes.fromhex(v["revoked_commit_id_hex"])
    sig1 = bytes.fromhex(v["epoch1"]["signature_hex"])
    verdict = judge_sbt_revocation(
        key, key_id, sig1, commit_id=live, epoch=epoch1, pin=None,
        proof=absence, openssl=openssl,
    )
    assert (verdict.verdict, verdict.epoch) == ("NOT_REVOKED_AS_OF", 1)
    verdict = judge_sbt_revocation(
        key, key_id, sig1, commit_id=revoked, epoch=epoch1, pin=None,
        proof=membership, openssl=openssl,
    )
    assert verdict.verdict == "REVOKED"
    pin1 = SbtRevocationPin(1, bytes.fromhex(v["epoch1"]["digest_hex"]))
    verdict = judge_sbt_revocation(
        key, key_id, bytes.fromhex(v["genesis"]["signature_hex"]),
        commit_id=live, epoch=genesis, pin=pin1, proof=absence, openssl=openssl,
    )
    assert (verdict.verdict, verdict.reason) == (
        "UNANCHORED", "revocation_epoch_rollback_below_pin")
    verdict = judge_sbt_revocation(
        key, key_id, None, commit_id=live, epoch=None, pin=None,
        proof=absence, openssl=openssl,
    )
    assert verdict.reason == "revocation_epoch_missing"
    verdict = judge_sbt_revocation(
        key, key_id, sig1, commit_id=revoked, epoch=epoch1, pin=None,
        proof=absence, openssl=openssl,
    )
    assert verdict.reason == "revocation_proof_for_other_credential"


def test_revocation_epoch_archive_entry_pin():
    """ADR-0052 published entries: strict shape refuses unconditionally;
    the earned pin needs OpenSSL 3.5+ signature verification."""
    from olympus_manifest.slh_dsa import (
        SbtRevocationPin,
        revocation_epoch_pin_from_archive_entry,
    )

    archive = json.loads(
        VECTOR_PATH.with_name("revocation_epoch_archive_entry_v1.json").read_text(
            encoding="utf-8"
        )
    )
    key = bytes.fromhex(archive["issuer_public_key_hex"])
    genesis_pin = SbtRevocationPin(0, bytes.fromhex(archive["genesis_entry"]["epochDigest"]))

    def refusal(entry, anchor, reason):
        with pytest.raises(ValueError, match=reason):
            revocation_epoch_pin_from_archive_entry(
                key, entry, anchor, openssl="/nonexistent/openssl"
            )

    refusal({**archive["adjacent_entry"], "extra": True}, None, "unknown field")
    refusal({**archive["adjacent_entry"], "epoch": "01"}, None, "malformed")
    refusal(
        {**archive["adjacent_entry"], "epochDigest": "00" * 32},
        None,
        "revocation_epoch_digest_mismatch",
    )
    refusal(
        {**archive["gap_entry"], "ancestry": [archive["gap_entry"]["ancestry"][0]] * 33},
        None,
        "revocation_epoch_archive_ancestry_too_large",
    )

    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    pin = revocation_epoch_pin_from_archive_entry(
        key, archive["adjacent_entry"], genesis_pin, openssl=openssl
    )
    assert pin == SbtRevocationPin(
        1, bytes.fromhex(archive["adjacent_entry"]["epochDigest"])
    )
    pin = revocation_epoch_pin_from_archive_entry(
        key, archive["gap_entry"], genesis_pin, openssl=openssl
    )
    assert pin.epoch == 2
    with pytest.raises(ValueError, match="revocation_epoch_equivocation_at_pin"):
        revocation_epoch_pin_from_archive_entry(
            key,
            archive["adjacent_entry"],
            SbtRevocationPin(1, bytes(32)),
            openssl=openssl,
        )
    with pytest.raises(ValueError, match="revocation_epoch_ancestry_not_contiguous"):
        revocation_epoch_pin_from_archive_entry(
            key, {**archive["gap_entry"], "ancestry": []}, genesis_pin, openssl=openssl
        )
