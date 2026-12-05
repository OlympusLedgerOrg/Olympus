# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Opt-in verification of pure SLH-DSA-SHA2-256s using OpenSSL 3.5+."""

import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Union

from blake3 import blake3

# SubjectPublicKeyInfo for id-slh-dsa-sha2-256s (2.16.840.1.101.3.4.3.24).
# The AlgorithmIdentifier omits parameters. The BIT STRING holds exactly
# 64 public-key bytes after the zero unused-bit count.
_SPKI_PREFIX = bytes.fromhex("3050300b0609608648016503040318034100")


class OpenSSLVerificationError(RuntimeError):
    """OpenSSL could not perform the requested verification."""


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
        try:
            result = subprocess.run(
                command, stdin=subprocess.DEVNULL, capture_output=True, timeout=10
            )
        except (OSError, subprocess.TimeoutExpired, NotImplementedError) as exc:
            raise OpenSSLVerificationError("Could not run OpenSSL for SLH-DSA") from exc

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
    trusted_key: bytes,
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
    if not isinstance(trusted_key, bytes) or len(trusted_key) != 64:
        raise ValueError("SLH-DSA-SHA2-256s public key must be 64 bytes")
    if not isinstance(signature, bytes) or len(signature) != 29_792:
        raise ValueError("SLH-DSA-SHA2-256s signature must be 29792 bytes")
    if any(
        not isinstance(value, bytes) or len(value) != 32
        for value in (key_id, statement, transition, smt_root)
    ):
        raise ValueError("Checkpoint digests and key ID must be 32 bytes")
    expected_id = blake3(_CHECKPOINT_KEY_DOMAIN + trusted_key).digest()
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
        trusted_key, message, signature, _CHECKPOINT_CONTEXT, openssl=openssl
    )
