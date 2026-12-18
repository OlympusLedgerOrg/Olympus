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
import math
import re
from collections.abc import Mapping
from typing import Any

from blake3 import blake3

_MANIFEST_ROOT = re.compile(r"[0-9a-f]{64}")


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
    document = _parse_manifest_json(manifest)
    root = document.get("manifest_root") if isinstance(document, dict) else None
    if not isinstance(root, str) or not _MANIFEST_ROOT.fullmatch(root):
        raise BindingError(
            "manifest has no manifest_root of exactly 64 lowercase hex characters"
        )
    return root


def _parse_manifest_json(manifest: bytes) -> Any:
    """Parse the committed blob as strict JSON.

    The blob is hash-committed evidence: its bytes must mean one thing
    in every runtime. Duplicate object keys (last-wins in plain
    ``json.loads``; a duplicated ``manifest_root`` is refused by the
    Rust serde parser), the non-JSON constants
    ``NaN``/``Infinity``/``-Infinity``, non-finite float tokens such
    as ``1e999``, and lone-surrogate string escapes are all refused
    with :class:`BindingError` naming the defect, rather than
    returning a root another reader would not see.
    """

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise BindingError(f'manifest JSON has duplicate object key "{key}"')
            obj[key] = value
        return obj

    def no_constant(token: str) -> Any:
        raise BindingError(f'manifest JSON has non-JSON constant "{token}"')

    def finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise BindingError(f'manifest JSON number "{token}" is not finite')
        return value

    try:
        document = json.loads(
            manifest,
            object_pairs_hook=no_duplicates,
            parse_constant=no_constant,
            parse_float=finite_float,
        )
    except BindingError:
        raise
    except (ValueError, RecursionError) as exc:  # includes UnicodeDecodeError
        raise BindingError(f"manifest is not JSON: {exc}") from exc
    _reject_lone_surrogates(document)
    return document


def _reject_lone_surrogates(document: Any) -> None:
    """Refuse lone-surrogate escapes anywhere in keys or string values.

    ``json.loads`` keeps a lone ``\\ud800`` as a surrogate code point
    (a valid pair is combined into one character); the Rust serde
    parser refuses the same bytes outright, so accepting them here
    would let the committed blob mean different things per runtime.
    """
    stack = [document]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
                raise BindingError(
                    "manifest JSON contains a lone-surrogate string escape"
                )
        elif isinstance(value, dict):
            stack.extend(value.keys())
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
