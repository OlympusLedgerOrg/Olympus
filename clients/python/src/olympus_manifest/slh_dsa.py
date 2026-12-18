# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Opt-in verification of pure SLH-DSA-SHA2-256s (and the bundle Ed25519
leg) using a trusted OpenSSL 3.5+ executable."""

import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional, Union

from blake3 import blake3

# SubjectPublicKeyInfo for id-slh-dsa-sha2-256s (2.16.840.1.101.3.4.3.24).
# The AlgorithmIdentifier omits parameters. The BIT STRING holds exactly
# 64 public-key bytes after the zero unused-bit count.
_SPKI_PREFIX = bytes.fromhex("3050300b0609608648016503040318034100")


class OpenSSLVerificationError(RuntimeError):
    """OpenSSL could not perform the requested verification."""


def _openssl_env(environ: Optional[Mapping[str, str]] = None) -> dict:
    """Build the only environment an OpenSSL child process may see (audit M10).

    Allowlist, not denylist: a denylist of ``OPENSSL_CONF``,
    ``OPENSSL_CONF_INCLUDE``, ``OPENSSL_MODULES``, ``OPENSSL_ENGINES``,
    loader variables (``LD_PRELOAD``/``LD_LIBRARY_PATH``,
    ``DYLD_INSERT_LIBRARIES``/``DYLD_LIBRARY_PATH``, ``LIBPATH``,
    ``SHLIB_PATH``), ``RANDFILE``, ``SSL_CERT_FILE``/``SSL_CERT_DIR``,
    ``HOME`` (``~/.rnd``) and friends misses the next variable OpenSSL or
    a loader learns to honour. Anything not listed here cannot reach the
    child, so ambient environment cannot choose the code or configuration
    that decides a verdict.

    Stock provider loading is preserved: with the ``OPENSSL_*`` overrides
    absent, OpenSSL falls back to the config, module and engine
    directories compiled into the executable the caller pinned by absolute
    path -- part of that trusted installation -- and the default provider
    carrying SLH-DSA-SHA2-256s and Ed25519 loads from there (or is built
    in). A provider reachable only through an environment override (a
    custom ``OPENSSL_CONF``/``OPENSSL_MODULES``, e.g. an out-of-tree
    provider) deliberately no longer loads; verification then fails
    closed as a backend error instead of silently trusting ambient
    configuration.

    ``PATH`` is omitted: the executable path is absolute, no shell runs,
    and ``pkeyutl`` spawns no helper, so a parent ``PATH`` would only add
    search surface. ``LANG``/``LC_ALL`` are pinned to ``C`` because the
    verdict classification below matches OpenSSL's English output
    substrings; locale must not change the outcome class. On Windows,
    ``SystemRoot``/``WINDIR`` are copied (case-insensitively) because
    system DLL and CSPRNG initialisation can require them; they name the
    OS installation, not OpenSSL configuration.
    """
    source = os.environ if environ is None else environ
    env = {"LANG": "C", "LC_ALL": "C"}
    if os.name == "nt":
        for name in ("SystemRoot", "WINDIR"):
            for key, value in source.items():
                if key.upper() == name.upper() and value:
                    env[name] = value
                    break
    return env


def _run_openssl(
    command: list, *, cwd: Path, label: str
) -> subprocess.CompletedProcess:
    """Run OpenSSL with a controlled environment and working directory.

    Every OpenSSL invocation in this module goes through here. ``cwd`` is
    the per-call temporary directory holding the inputs (fresh, and
    owner-only on POSIX): relative config-include, module, engine or
    ``.rnd`` resolution then cannot reach files planted in the caller's
    working directory, and a package directory -- which may be shared or
    writable and persists planted files -- is never used. All file
    arguments are absolute, so the controlled cwd changes nothing else.
    """
    try:
        return subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            env=_openssl_env(),
            cwd=cwd,
        )
    except (OSError, subprocess.TimeoutExpired, NotImplementedError) as exc:
        raise OpenSSLVerificationError(f"Could not run OpenSSL for {label}") from exc


def verify_slh_dsa_sha2_256s(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
    *,
    openssl: Union[str, Path],
) -> bool:
    """Verify a signature under the caller's trusted key and expected context.

    Pass the absolute path of a trusted OpenSSL 3.5+ executable. Returns False
    for an invalid signature and raises on malformed input or backend failure.
    For a hybrid envelope, the caller supplies the expected signing message and
    separately verifies the Ed25519 leg.
    """
    if not isinstance(public_key, bytes) or len(public_key) != 64:
        raise ValueError("SLH-DSA-SHA2-256s public key must be 64 bytes")
    if not isinstance(message, bytes) or not message:
        raise ValueError("SLH-DSA message must be nonempty bytes")
    if not isinstance(signature, bytes) or len(signature) != 29_792:
        raise ValueError("SLH-DSA-SHA2-256s signature must be 29792 bytes")
    if not isinstance(context, bytes) or len(context) > 255:
        raise ValueError("SLH-DSA context must be at most 255 bytes")

    executable = Path(openssl)
    if not executable.is_absolute():
        raise ValueError("OpenSSL executable path must be absolute")

    with TemporaryDirectory(prefix="olympus-slh-dsa-") as directory:
        root = Path(directory)
        key_file = root / "key.der"
        message_file = root / "message.bin"
        signature_file = root / "signature.bin"
        key_file.write_bytes(_SPKI_PREFIX + public_key)
        message_file.write_bytes(message)
        signature_file.write_bytes(signature)

        command = [
            str(executable),
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            str(key_file),
            "-in",
            str(message_file),
            "-sigfile",
            str(signature_file),
        ]
        if context:
            command.extend(["-pkeyopt", "hexcontext-string:" + context.hex()])
        result = _run_openssl(command, cwd=root, label="SLH-DSA")

    if result.returncode == 0:
        return True
    if result.returncode == 1 and result.stdout.strip() == b"Signature Verification Failure":
        return False
    raise OpenSSLVerificationError(
        f"OpenSSL could not verify SLH-DSA (exit {result.returncode}). "
        "Check that the executable supports SLH-DSA-SHA2-256s."
    )


_CHECKPOINT_CONTEXT = b"OLY:CHECKPOINT:PQ:V1"
_CHECKPOINT_SUITE = b"slh-dsa-sha2-256s"
_CHECKPOINT_KEY_DOMAIN = b"OLY:CHECKPOINT:PQ:KEY:V1"


def verify_checkpoint_pq(
    public_key: bytes,
    key_id: bytes,
    signature: bytes,
    *,
    statement: bytes,
    transition: bytes,
    smt_root: bytes,
    openssl: Union[str, Path],
) -> bool:
    """Verify the checkpoint SLH-DSA leg using an independently trusted key.

    The caller reconstructs the unreduced BLAKE3 digests and verifies the BJJ legs.
    """
    if not isinstance(public_key, bytes) or len(public_key) != 64:
        raise ValueError("SLH-DSA-SHA2-256s public key must be 64 bytes")
    if not isinstance(signature, bytes) or len(signature) != 29_792:
        raise ValueError("SLH-DSA-SHA2-256s signature must be 29792 bytes")
    if any(
        not isinstance(value, bytes) or len(value) != 32
        for value in (key_id, statement, transition, smt_root)
    ):
        raise ValueError("Checkpoint digests and key ID must be 32 bytes")
    expected_id = blake3(_CHECKPOINT_KEY_DOMAIN + public_key).digest()
    if key_id != expected_id:
        return False
    message = blake3(
        _CHECKPOINT_CONTEXT
        + len(_CHECKPOINT_SUITE).to_bytes(4, "big")
        + _CHECKPOINT_SUITE
        + expected_id
        + statement
        + transition
        + smt_root
    ).digest()
    return verify_slh_dsa_sha2_256s(
        public_key, message, signature, _CHECKPOINT_CONTEXT, openssl=openssl
    )


# ADR-0048 step 3: SLH-DSA-SHA2-256s credential (SBT) signatures.
_SBT_KEY_DOMAIN = b"OLY:SBT:PQ:KEY:V1"
_SBT_ISSUE_CONTEXT = b"OLY:SBT:PQ:ISSUE:V2"
_SBT_REVOKE_CONTEXT = b"OLY:SBT:PQ:REVOKE:V2"
_SBT_QUORUM_CONTEXT = b"OLY:SBT:QUORUM:V3"
SBT_QUORUM_V3_MAX_ROSTER = 10
_SUITE_LP = len(_CHECKPOINT_SUITE).to_bytes(4, "big") + _CHECKPOINT_SUITE


def _require(value: bytes, length: int, what: str) -> None:
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"{what} must be {length} bytes")


def sbt_pq_key_id(public_key: bytes) -> bytes:
    """BLAKE3("OLY:SBT:PQ:KEY:V1" || public key): the key ID a credential names."""
    _require(public_key, 64, "SLH-DSA-SHA2-256s public key")
    return blake3(_SBT_KEY_DOMAIN + public_key).digest()


@dataclass(frozen=True)
class SbtQuorumPolicy:
    """The quorum policy a V2 issuer/revoker signature binds (audit M8).

    State it explicitly: ``SbtQuorumPolicy.not_required()`` or
    ``SbtQuorumPolicy.required(threshold, roster)``. There is no
    non-quorum default, so a quorum credential cannot be silently
    verified as single-signer after its quorum columns were nulled.
    """

    quorum_required: bool
    threshold: int = 0
    roster: tuple = ()

    @classmethod
    def not_required(cls) -> "SbtQuorumPolicy":
        return cls(quorum_required=False)

    @classmethod
    def required(cls, threshold: int, roster: Sequence[bytes]) -> "SbtQuorumPolicy":
        return cls(quorum_required=True, threshold=threshold, roster=tuple(roster))


def _sbt_quorum_policy_tail(policy: SbtQuorumPolicy) -> bytes:
    if not isinstance(policy, SbtQuorumPolicy):
        raise ValueError(
            "quorum policy must be stated explicitly: "
            "SbtQuorumPolicy.not_required() or SbtQuorumPolicy.required(threshold, roster)"
        )
    if not policy.quorum_required:
        if policy.threshold != 0 or policy.roster:
            raise ValueError("non-quorum policy must carry no threshold or roster")
        return b"\x00" + (0).to_bytes(4, "big") + (0).to_bytes(4, "big")
    for key in policy.roster:
        _require(key, 64, "Roster key")
    members = sorted(set(policy.roster))
    if len(members) < 2:
        raise ValueError("SBT quorum roster needs two distinct members")
    if len(members) > SBT_QUORUM_V3_MAX_ROSTER:
        raise ValueError(
            f"SBT quorum roster has {len(members)} distinct members, "
            f"over the maximum of {SBT_QUORUM_V3_MAX_ROSTER}"
        )
    if type(policy.threshold) is not int or not 2 <= policy.threshold <= len(members):
        raise ValueError(
            f"SBT quorum threshold {policy.threshold} is outside 2..={len(members)}"
        )
    body = b"".join(_SUITE_LP + len(key).to_bytes(4, "big") + key for key in members)
    return (
        b"\x01"
        + policy.threshold.to_bytes(4, "big")
        + len(members).to_bytes(4, "big")
        + body
    )


def sbt_pq_issue_message(key_id: bytes, commit_id: bytes, policy: SbtQuorumPolicy) -> bytes:
    """The V2 issuer-signature digest over commit_id and the quorum policy."""
    _require(key_id, 32, "Key ID")
    _require(commit_id, 32, "commit_id")
    return blake3(
        _SBT_ISSUE_CONTEXT + _SUITE_LP + key_id + commit_id + _sbt_quorum_policy_tail(policy)
    ).digest()


def sbt_pq_revoke_message(
    key_id: bytes, commit_id: bytes, revoked_at_unix: int, policy: SbtQuorumPolicy
) -> bytes:
    """The V2 revocation digest, binding the same policy as issuance."""
    _require(key_id, 32, "Key ID")
    _require(commit_id, 32, "commit_id")
    return blake3(
        _SBT_REVOKE_CONTEXT
        + _SUITE_LP
        + key_id
        + commit_id
        + revoked_at_unix.to_bytes(8, "big", signed=True)
        + _sbt_quorum_policy_tail(policy)
    ).digest()


def sbt_quorum_v3_message(claim_id: bytes, threshold: int, roster: list) -> bytes:
    """The OLY:SBT:QUORUM:V3 approval (ADR-0048 Quorum approvals).

    The roster is deduplicated and sorted. A threshold outside 2..=N, fewer
    than two distinct keys, or more than ``SBT_QUORUM_V3_MAX_ROSTER`` distinct
    keys raises ValueError as the producer refuses it.
    """
    _require(claim_id, 32, "claim_id")
    for key in roster:
        _require(key, 64, "Roster key")
    members = sorted(set(roster))
    if len(members) < 2:
        raise ValueError("SBT quorum roster needs two distinct members")
    if len(members) > SBT_QUORUM_V3_MAX_ROSTER:
        raise ValueError(
            f"SBT quorum roster has {len(members)} distinct members, "
            f"over the maximum of {SBT_QUORUM_V3_MAX_ROSTER}"
        )
    if type(threshold) is not int or not 2 <= threshold <= len(members):
        raise ValueError(f"SBT quorum threshold {threshold} is outside 2..={len(members)}")
    body = b"".join(_SUITE_LP + len(key).to_bytes(4, "big") + key for key in members)
    return blake3(
        _SBT_QUORUM_CONTEXT
        + len(claim_id).to_bytes(4, "big")
        + claim_id
        + threshold.to_bytes(4, "big")
        + len(members).to_bytes(4, "big")
        + body
    ).digest()


def verify_sbt_issue_pq(
    public_key: bytes,
    key_id: bytes,
    signature: bytes,
    *,
    commit_id: bytes,
    policy: SbtQuorumPolicy,
    openssl: Union[str, Path],
) -> bool:
    """Verify an issuer signature under a pinned key, over the stated policy."""
    _require(signature, 29_792, "SLH-DSA-SHA2-256s signature")
    if sbt_pq_key_id(public_key) != key_id:
        return False
    message = sbt_pq_issue_message(key_id, commit_id, policy)
    return verify_slh_dsa_sha2_256s(
        public_key, message, signature, _SBT_ISSUE_CONTEXT, openssl=openssl
    )


def verify_sbt_revoke_pq(
    public_key: bytes,
    key_id: bytes,
    signature: bytes,
    *,
    commit_id: bytes,
    revoked_at_unix: int,
    policy: SbtQuorumPolicy,
    openssl: Union[str, Path],
) -> bool:
    """Verify a revocation signature under a pinned key, over the same policy."""
    _require(signature, 29_792, "SLH-DSA-SHA2-256s signature")
    if sbt_pq_key_id(public_key) != key_id:
        return False
    message = sbt_pq_revoke_message(key_id, commit_id, revoked_at_unix, policy)
    return verify_slh_dsa_sha2_256s(
        public_key, message, signature, _SBT_REVOKE_CONTEXT, openssl=openssl
    )


@dataclass(frozen=True)
class SbtQuorumApproval:
    key_id: bytes
    signature: bytes


@dataclass(frozen=True)
class SbtQuorumOutcome:
    valid_approvals: int
    threshold: int
    roster_size: int
    issuer_anchored: bool

    @property
    def satisfied(self) -> bool:
        return self.valid_approvals >= self.threshold

    @property
    def accepted(self) -> bool:
        """Threshold met and issuer-anchored: the only accepting verdict."""
        return self.satisfied and self.issuer_anchored


def verify_sbt_quorum_v3(
    claim_id: bytes,
    threshold: int,
    roster: Sequence[bytes],
    approvals: Sequence[SbtQuorumApproval],
    trusted_issuers: Sequence[bytes],
    *,
    openssl: Union[str, Path],
) -> SbtQuorumOutcome:
    """Verify a quorum credential and require the issuer anchor.

    ``threshold`` and ``roster`` must come from the pinned credential, never
    from the approvals. ``trusted_issuers`` is the caller's independently
    pinned, role- and time-filtered set; it must be non-empty. The roster
    cap and the approvals-over-roster refusal are checked before OpenSSL
    runs. A malformed or invalid approval is not counted. Accept only when
    ``outcome.accepted`` is true.
    """
    if not trusted_issuers:
        raise ValueError("SBT quorum verification requires a non-empty trusted-issuer set")
    for key in trusted_issuers:
        _require(key, 64, "Trusted issuer key")
    message = sbt_quorum_v3_message(claim_id, threshold, list(roster))
    members = sorted(set(roster))
    if len(approvals) > len(members):
        raise ValueError(
            f"SBT quorum presents {len(approvals)} approvals for a roster of {len(members)}"
        )
    by_id = {sbt_pq_key_id(key): key for key in members}
    counted: set[bytes] = set()
    for approval in approvals:
        member = by_id.get(approval.key_id)
        if member is None or member in counted:
            continue
        signature = approval.signature
        if not isinstance(signature, bytes) or len(signature) != 29_792:
            continue
        if verify_slh_dsa_sha2_256s(
            member, message, signature, _SBT_QUORUM_CONTEXT, openssl=openssl
        ):
            counted.add(member)
    return SbtQuorumOutcome(
        valid_approvals=len(counted),
        threshold=threshold,
        roster_size=len(members),
        issuer_anchored=any(member in trusted_issuers for member in counted),
    )


# SubjectPublicKeyInfo for Ed25519 (1.3.101.112): fixed 12-byte prefix,
# then the 32 raw public-key bytes.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def verify_ed25519(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    openssl: Union[str, Path],
) -> bool:
    """Verify an Ed25519 signature via the caller's trusted OpenSSL.

    Returns False for an invalid signature (including a public key
    OpenSSL refuses to load) and raises
    :class:`OpenSSLVerificationError` on backend failure, never a
    verdict. OpenSSL's Ed25519 verification is strict RFC 8032.
    """
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")
    executable = Path(openssl)
    if not executable.is_absolute():
        raise ValueError("OpenSSL executable path must be absolute")

    with TemporaryDirectory(prefix="olympus-ed25519-") as directory:
        root = Path(directory)
        key_file = root / "key.der"
        message_file = root / "message.bin"
        signature_file = root / "signature.bin"
        key_file.write_bytes(_ED25519_SPKI_PREFIX + public_key)
        message_file.write_bytes(message)
        signature_file.write_bytes(signature)
        command = [
            str(executable),
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            str(key_file),
            "-rawin",
            "-in",
            str(message_file),
            "-sigfile",
            str(signature_file),
        ]
        result = _run_openssl(command, cwd=root, label="Ed25519")

    if result.returncode == 0:
        return True
    if result.returncode == 1 and result.stdout.strip() == b"Signature Verification Failure":
        return False
    # A bundle-named key OpenSSL cannot load is an invalid signature leg,
    # not a backend failure: the key is attacker-chosen evidence.
    if b"Could not read key" in result.stderr or b"Unable to load" in result.stderr:
        return False
    raise OpenSSLVerificationError(
        f"OpenSSL could not verify Ed25519 (exit {result.returncode})."
    )


# ADR-0052: issuer-signed monotonic revocation epochs. "Not revoked" is an
# anchored absence claim against the epoch's signed SMT set root; verdicts
# name the epoch/root and are never plain VALID.
_REVOCATION_EPOCH_CONTEXT = b"OLY:SBT:REVOCATION-EPOCH:V1"
REVOCATION_SHARD_ID = "sbt-revocations"
_REVOCATION_LEAF_PARSER_ID = "olympus-revocation-epoch-v1"
_REVOCATION_LEAF_PARSER_VERSION = "v1"
_REVOCATION_LEAF_MODEL_HASH = "none"


@dataclass(frozen=True)
class SbtRevocationEpoch:
    epoch: int
    prev_epoch_digest: bytes
    set_root: bytes
    revoked_count: int
    issued_at_unix: int


@dataclass(frozen=True)
class SbtRevocationPin:
    """Newest epoch the caller has retained; rollback below it refuses."""

    epoch: int
    epoch_digest: bytes


@dataclass(frozen=True)
class SbtRevocationVerdict:
    verdict: str  # NOT_REVOKED_AS_OF | REVOKED | UNANCHORED | MALFORMED
    epoch: Optional[int]
    set_root: Optional[bytes]
    reason: Optional[str]


def sbt_revocation_epoch_message(key_id: bytes, epoch: SbtRevocationEpoch) -> bytes:
    """ADR-0052 epoch statement digest (see module comment)."""
    _require(key_id, 32, "Key ID")
    _require(epoch.prev_epoch_digest, 32, "prev_epoch_digest")
    _require(epoch.set_root, 32, "set_root")
    return blake3(
        _REVOCATION_EPOCH_CONTEXT
        + _SUITE_LP
        + key_id
        + epoch.epoch.to_bytes(8, "big")
        + epoch.prev_epoch_digest
        + epoch.set_root
        + epoch.revoked_count.to_bytes(8, "big")
        + epoch.issued_at_unix.to_bytes(8, "big", signed=True)
    ).digest()


def judge_sbt_revocation(
    public_key: bytes,
    key_id: bytes,
    signature: Optional[bytes],
    *,
    commit_id: bytes,
    epoch: Optional[SbtRevocationEpoch],
    pin: Optional[SbtRevocationPin],
    proof: Optional[dict],
    openssl: Union[str, Path],
) -> SbtRevocationVerdict:
    """Judge a credential against a signed revocation epoch (ADR-0052).

    ``public_key`` is the caller's pinned authority key. Missing epoch or
    proof is UNANCHORED, never not-revoked; rollback below ``pin`` and
    equivocation at ``pin`` refuse by name. ``proof`` uses the SMT dict
    shape (``kind``/``key``/``siblings`` plus leaf provenance for
    existence) with byte values.
    """
    from . import hashing, smt

    _require(commit_id, 32, "commit_id")
    if epoch is None or signature is None:
        return SbtRevocationVerdict("UNANCHORED", None, None, "revocation_epoch_missing")
    _require(key_id, 32, "Key ID")
    _require(signature, 29_792, "SLH-DSA-SHA2-256s signature")
    digest = sbt_revocation_epoch_message(key_id, epoch)
    if sbt_pq_key_id(public_key) != key_id or not verify_slh_dsa_sha2_256s(
        public_key, digest, signature, _REVOCATION_EPOCH_CONTEXT, openssl=openssl
    ):
        return SbtRevocationVerdict(
            "MALFORMED", None, None, "revocation_epoch_signature_invalid"
        )
    if pin is not None:
        if epoch.epoch < pin.epoch:
            return SbtRevocationVerdict(
                "UNANCHORED", None, None, "revocation_epoch_rollback_below_pin"
            )
        if epoch.epoch == pin.epoch and digest != pin.epoch_digest:
            return SbtRevocationVerdict(
                "MALFORMED", None, None, "revocation_epoch_equivocation_at_pin"
            )
    if proof is None:
        return SbtRevocationVerdict(
            "UNANCHORED", None, None, "revocation_absence_proof_missing"
        )
    expected_key = hashing.shard_record_key(REVOCATION_SHARD_ID, commit_id)
    if proof.get("key") != expected_key:
        return SbtRevocationVerdict(
            "MALFORMED", None, None, "revocation_proof_for_other_credential"
        )
    kind = proof.get("kind")
    if kind == "existence":
        if (
            proof.get("shard_id") != REVOCATION_SHARD_ID
            or proof.get("parser_id") != _REVOCATION_LEAF_PARSER_ID
            or proof.get("canonical_parser_version") != _REVOCATION_LEAF_PARSER_VERSION
            or proof.get("model_hash") != _REVOCATION_LEAF_MODEL_HASH
        ):
            return SbtRevocationVerdict(
                "MALFORMED", None, None, "revocation_proof_malformed"
            )
        fields = {k: proof[k] for k in proof if k != "kind"}
        if not smt.verify_existence_against_shard_root(
            fields, REVOCATION_SHARD_ID, epoch.set_root
        ):
            return SbtRevocationVerdict(
                "MALFORMED", None, None, "revocation_proof_root_mismatch"
            )
        return SbtRevocationVerdict("REVOKED", epoch.epoch, epoch.set_root, None)
    if kind == "non_existence":
        fields = {k: proof[k] for k in proof if k != "kind"}
        if not smt.verify_nonexistence_against_shard_root(
            fields, REVOCATION_SHARD_ID, epoch.set_root
        ):
            return SbtRevocationVerdict(
                "MALFORMED", None, None, "revocation_proof_root_mismatch"
            )
        return SbtRevocationVerdict(
            "NOT_REVOKED_AS_OF", epoch.epoch, epoch.set_root, None
        )
    return SbtRevocationVerdict("MALFORMED", None, None, "revocation_proof_malformed")


_ARCHIVE_ENTRY_SCHEMA_V1 = "olympus-revocation-epoch-archive-entry/v1"
_MAX_ARCHIVE_ANCESTRY = 32
_EPOCH_FIELDS = frozenset(
    {
        "epoch",
        "prevEpochDigest",
        "setRoot",
        "revokedCount",
        "issuedAtUnix",
        "keyId",
        "signature",
        "epochDigest",
    }
)


def _archive_decimal(value: object, low: int, high: int, what: str) -> int:
    if not isinstance(value, str) or not value:
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what}")
    digits = value[1:] if value.startswith("-") else value
    if not digits.isdigit() or (len(digits) > 1 and digits.startswith("0")):
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what}")
    parsed = int(value)
    if str(parsed) != value or not low <= parsed <= high:
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what}")
    return parsed


def _archive_hex(value: object, length: int, what: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != length * 2
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what}")
    return bytes.fromhex(value)


def _archive_statement(wire: object, what: str) -> tuple:
    if not isinstance(wire, dict):
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what}")
    allowed = _EPOCH_FIELDS | ({"schema", "ancestry"} if what == "head" else frozenset())
    unknown = set(wire) - allowed
    if unknown:
        raise ValueError(
            f"revocation_epoch_archive_entry_malformed: unknown field {sorted(unknown)[0]}"
        )
    if not _EPOCH_FIELDS <= set(wire):
        raise ValueError(f"revocation_epoch_archive_entry_malformed: {what} missing field")
    epoch = SbtRevocationEpoch(
        epoch=_archive_decimal(wire["epoch"], 0, 2**64 - 1, f"{what} epoch"),
        prev_epoch_digest=_archive_hex(wire["prevEpochDigest"], 32, f"{what} prevEpochDigest"),
        set_root=_archive_hex(wire["setRoot"], 32, f"{what} setRoot"),
        revoked_count=_archive_decimal(
            wire["revokedCount"], 0, 2**64 - 1, f"{what} revokedCount"
        ),
        issued_at_unix=_archive_decimal(
            wire["issuedAtUnix"], -(2**63), 2**63 - 1, f"{what} issuedAtUnix"
        ),
    )
    return (
        epoch,
        _archive_hex(wire["keyId"], 32, f"{what} keyId"),
        _archive_hex(wire["signature"], 29_792, f"{what} signature"),
        _archive_hex(wire["epochDigest"], 32, f"{what} epochDigest"),
    )


def revocation_epoch_pin_from_archive_entry(
    public_key: bytes,
    entry: dict,
    anchor: Optional[SbtRevocationPin] = None,
    *,
    openssl: Union[str, Path],
) -> SbtRevocationPin:
    """Verify one published revocation-epoch archive entry (ADR-0052)
    under the caller's pinned key and return the pin it earns for
    ``judge_sbt_revocation``.

    Every ancestry and head signature verifies and every stated digest
    recomputes before any pin is returned; with an ``anchor`` pin the
    ancestry must be exactly the epochs strictly between anchor and
    head. Raises ``ValueError`` naming the refusal reason. Takes the
    parsed JSON object; duplicate-key rejection is the strict text
    parser's job (the Rust CLI), not this mirror's.
    """
    _require(public_key, 64, "SLH-DSA-SHA2-256s public key")
    if not isinstance(entry, dict):
        raise ValueError("revocation_epoch_archive_entry_malformed: entry")
    if entry.get("schema") != _ARCHIVE_ENTRY_SCHEMA_V1:
        raise ValueError("revocation_epoch_archive_entry_schema_unsupported")
    ancestry = entry.get("ancestry")
    if not isinstance(ancestry, list):
        raise ValueError("revocation_epoch_archive_entry_malformed: ancestry")
    if len(ancestry) > _MAX_ARCHIVE_ANCESTRY:
        raise ValueError("revocation_epoch_archive_ancestry_too_large")
    chain = [_archive_statement(wire, f"ancestry[{i}]") for i, wire in enumerate(ancestry)]
    chain.append(_archive_statement(entry, "head"))
    for epoch, key_id, signature, stated_digest in chain:
        digest = sbt_revocation_epoch_message(key_id, epoch)
        if digest != stated_digest:
            raise ValueError("revocation_epoch_digest_mismatch")
        if sbt_pq_key_id(public_key) != key_id or not verify_slh_dsa_sha2_256s(
            public_key, digest, signature, _REVOCATION_EPOCH_CONTEXT, openssl=openssl
        ):
            raise ValueError("revocation_epoch_signature_invalid")
    for (prev, _, _, prev_digest), (epoch, _, _, _) in zip(chain, chain[1:]):
        if epoch.epoch != prev.epoch + 1:
            raise ValueError("revocation_epoch_ancestry_not_contiguous")
        if epoch.prev_epoch_digest != prev_digest:
            raise ValueError("revocation_epoch_ancestry_prev_digest_mismatch")
    head, _, _, head_digest = chain[-1]
    if anchor is not None:
        if head.epoch < anchor.epoch:
            raise ValueError("revocation_epoch_rollback_below_pin")
        if head.epoch == anchor.epoch:
            if len(chain) != 1:
                raise ValueError("revocation_epoch_ancestry_not_contiguous")
            if head_digest != anchor.epoch_digest:
                raise ValueError("revocation_epoch_equivocation_at_pin")
        else:
            if len(chain) - 1 != head.epoch - anchor.epoch - 1:
                raise ValueError("revocation_epoch_ancestry_not_contiguous")
            if chain[0][0].prev_epoch_digest != anchor.epoch_digest:
                raise ValueError("revocation_epoch_ancestry_prev_digest_mismatch")
    elif chain[0][0].epoch == 0 and chain[0][0].prev_epoch_digest != bytes(32):
        raise ValueError("revocation_epoch_genesis_prev_digest_nonzero")
    return SbtRevocationPin(head.epoch, head_digest)
