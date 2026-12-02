# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Bind an ``olympus-proof-v1`` ledger proof to the manifest bytes it commits.

``content_hash`` is folded into the signed snapshot digest, so comparing it
against BLAKE3 of the fetched manifest is what makes that manifest's
``manifest_root`` trustworthy. Mirrors
``olympus verify <bundle> --manifest <blob>`` in the Rust CLI; the snapshot
signature itself is still checked by the Rust verifier.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from blake3 import blake3


class BindingError(ValueError):
    """The proof does not commit exactly these manifest bytes."""


def bind_manifest(proof: Mapping[str, Any], manifest: bytes) -> str:
    """Return the manifest's ``manifest_root`` iff the proof commits it.

    Pass the raw fetched bytes, never a re-serialization or decoded text: any
    byte difference (including newline translation) changes the hash. Raises
    :class:`BindingError` when the proof, the blob, or the document is unusable.
    """
    expected = proof.get("content_hash") if isinstance(proof, Mapping) else None
    if not isinstance(expected, str):
        raise BindingError("proof has no content_hash")
    actual = blake3(manifest).hexdigest()
    if actual.lower() != expected.lower():
        raise BindingError(
            f"manifest is not the committed blob: blake3 {actual}, "
            f"proof content_hash {expected}"
        )
    try:
        document = json.loads(manifest)
    except ValueError as exc:  # includes UnicodeDecodeError
        raise BindingError(f"manifest is not JSON: {exc}") from exc
    root = document.get("manifest_root") if isinstance(document, dict) else None
    if not isinstance(root, str) or len(root) != 64:
        raise BindingError("manifest has no 64-hex manifest_root")
    return root
