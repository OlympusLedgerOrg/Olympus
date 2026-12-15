# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""The evidence's contentHash (or a receipt's content_hash) must name the fetched manifest bytes."""

import json

import pytest
from blake3 import blake3

from olympus_manifest import bind_manifest
from olympus_manifest.binding import BindingError

ROOT = "ab" * 32


def _manifest() -> bytes:
    return json.dumps({"dataset_id": "ds", "manifest_root": ROOT}, sort_keys=True).encode()


def _proof(blob: bytes) -> dict:
    return {"content_hash": blake3(blob).hexdigest()}


def test_binds_the_committed_blob():
    blob = _manifest()
    assert bind_manifest(_proof(blob), blob) == ROOT


def test_refuses_a_tampered_blob():
    blob = _manifest()
    with pytest.raises(BindingError, match="not the committed blob"):
        bind_manifest(_proof(blob), blob + b"\n")


def test_refuses_committed_bytes_that_are_not_a_manifest():
    blob = b"{}"
    with pytest.raises(BindingError, match="64-hex manifest_root"):
        bind_manifest(_proof(blob), blob)


def test_refuses_a_proof_without_content_hash():
    with pytest.raises(BindingError, match="content_hash"):
        bind_manifest({}, _manifest())


def test_binds_fetched_evidence_by_its_contenthash():
    # `olympus fetch` saves the evidence object, whose field is camelCase.
    blob = _manifest()
    evidence = {"contentHash": blake3(blob).hexdigest()}
    assert bind_manifest(evidence, blob) == ROOT
    with pytest.raises(BindingError, match="not the committed blob"):
        bind_manifest(evidence, blob + b"\n")
