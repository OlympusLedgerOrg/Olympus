"""Olympus dataset-manifest Python SDK.

A pip-installable client for verifying Olympus record proofs and talking to a
node. The cryptographic commitment (``manifest_root``) is produced by the Rust
``olympus`` CLI / ``olympus-manifest`` crate — the source of truth — and this
package re-verifies it byte-for-byte (see ``tests/test_parity.py``).

Quick start::

    from olympus_manifest import verify, Verdict
    import json
    bundle   = json.load(open("proof.json"))
    manifest = json.load(open("manifest.json"))
    assert verify(bundle, bytes.fromhex(manifest["manifest_root"])).is_valid
"""

from .binding import BindingError, bind_manifest
from .proof import (
    ProofVerdict,
    Verdict,
    record_tree_key,
    verify,
    verify_against_manifest,
    verify_against_manifest_detailed,
    verify_detailed,
)
from .client import OlympusClient, hash_file, scan
from . import hashing, smt

__all__ = [
    "Verdict",
    "ProofVerdict",
    "BindingError",
    "bind_manifest",
    "verify",
    "verify_against_manifest",
    "verify_detailed",
    "verify_against_manifest_detailed",
    "record_tree_key",
    "OlympusClient",
    "hash_file",
    "scan",
    "hashing",
    "smt",
]

__version__ = "0.12.0"
