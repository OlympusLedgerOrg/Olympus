# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Bind a record's ledger evidence to the manifest bytes it commits.

The evidence is ``olympus fetch`` output: the record's BLAKE3 snapshot path
under a format-3 checkpoint. Its ``contentHash`` is an input to the record's
snapshot leaf, which the signed checkpoint root covers, so comparing it against
BLAKE3 of the fetched manifest is what makes that manifest's ``manifest_root``
trustworthy. Mirrors ``olympus verify <evidence> --manifest <blob>`` in the
Rust CLI; the path and the checkpoint's SLH-DSA signature are still checked by
``olympus verify`` (or the Audit Proof tab), not here.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from blake3 import blake3


class BindingError(ValueError):
    """The proof does not commit exactly these manifest bytes."""


def bind_manifest(proof: Mapping[str, Any], manifest: bytes) -> str:
    """Return the manifest's ``manifest_root`` iff the evidence commits it.

    ``proof`` is the evidence object (``contentHash``) or a record receipt
    (``content_hash``).

    Pass the raw fetched bytes, never a re-serialization or decoded text: any
    byte difference (including newline translation) changes the hash. Raises
    :class:`BindingError` when the proof, the blob, or the document is unusable.
    """
    expected = None
    if isinstance(proof, Mapping):
        expected = proof.get("contentHash", proof.get("content_hash"))
    if not isinstance(expected, str):
        raise BindingError("proof has no contentHash or content_hash")
    actual = blake3(manifest).hexdigest()
    if actual.lower() != expected.lower():
        raise BindingError(
            f"manifest is not the committed blob: blake3 {actual}, "
            f"evidence contentHash {expected}"
        )
    try:
        document = json.loads(manifest)
    except ValueError as exc:  # includes UnicodeDecodeError
        raise BindingError(f"manifest is not JSON: {exc}") from exc
    root = document.get("manifest_root") if isinstance(document, dict) else None
    if not isinstance(root, str) or len(root) != 64:
        raise BindingError("manifest has no 64-hex manifest_root")
    return root
