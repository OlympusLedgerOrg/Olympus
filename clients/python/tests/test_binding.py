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
    with pytest.raises(BindingError, match="64 lowercase hex"):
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


# ── audit M6: strict JSON for the hash-committed blob ───────────────────────
# The blob is committed by hash, so every runtime must read the same
# manifest_root from the same bytes. Each blob below is genuinely
# committed (the proof names its BLAKE3); only the parsing is at fault.
# The positive control is test_binds_the_committed_blob above.


@pytest.mark.parametrize(
    "blob,reason",
    [
        # Two manifest_root keys: last-wins would return ROOT while
        # the Rust serde parser refuses the duplicate field outright.
        (
            ('{"manifest_root":"' + "cd" * 32 + '","manifest_root":"' + ROOT + '"}').encode(),
            'duplicate object key "manifest_root"',
        ),
        # Duplicate keys are refused at any depth, not just the root.
        (
            ('{"manifest_root":"' + ROOT + '","metadata":{"a":1,"a":2}}').encode(),
            'duplicate object key "a"',
        ),
        # 64 characters is not a root: it must be lowercase hex.
        (('{"manifest_root":"' + "zz" * 32 + '"}').encode(), "64 lowercase hex"),
        (('{"manifest_root":"' + "AB" * 32 + '"}').encode(), "64 lowercase hex"),
        (('{"manifest_root":"' + "ab" * 31 + '"}').encode(), "64 lowercase hex"),
        # Non-JSON constants plain json.loads accepts.
        (('{"manifest_root":"' + ROOT + '","x":NaN}').encode(), 'non-JSON constant "NaN"'),
        (
            ('{"manifest_root":"' + ROOT + '","x":Infinity}').encode(),
            'non-JSON constant "Infinity"',
        ),
        (
            ('{"manifest_root":"' + ROOT + '","x":-Infinity}').encode(),
            'non-JSON constant "-Infinity"',
        ),
        # A float token that overflows to infinity is not finite either.
        (('{"manifest_root":"' + ROOT + '","x":1e999}').encode(), "is not finite"),
        # Lone-surrogate escapes, in a value and in a key.
        (
            ('{"manifest_root":"' + ROOT + '","x":"\\ud800"}').encode(),
            "lone-surrogate",
        ),
        (
            ('{"manifest_root":"' + ROOT + '","\\ud800":1}').encode(),
            "lone-surrogate",
        ),
    ],
)
def test_refuses_non_strict_manifest_json(blob, reason):
    with pytest.raises(BindingError, match=reason):
        bind_manifest(_proof(blob), blob)


def test_binds_manifest_with_valid_surrogate_pair_and_float():
    # Positive control for the strictness above: a paired surrogate
    # escape and a finite float are ordinary JSON and still bind.
    blob = (
        '{"manifest_root":"' + ROOT + '","dataset_id":"\\ud83d\\ude00","created_at":1.5}'
    ).encode()
    assert bind_manifest(_proof(blob), blob) == ROOT


# ── slice 4 residual: unknown manifest fields ───────────────────────────────
# The Rust DatasetManifest tree is deny_unknown_fields at every level;
# an extra field tolerated here would let the committed blob mean one
# thing to this reader and be refused by the Rust reader. Positive
# control: test_binds_the_committed_blob above.

_UNKNOWN_FIELD_BLOBS = [
    ({"dataset_id": "ds", "manifest_root": ROOT, "extra": 1}, 'manifest has unknown field "extra"'),
    (
        {"manifest_root": ROOT, "metadata": {"parser_id": "p", "extra": 1}},
        'manifest.metadata has unknown field "extra"',
    ),
    (
        {"manifest_root": ROOT, "shards": [{"shard_id": "s", "extra": 1}]},
        'manifest.shards[0] has unknown field "extra"',
    ),
    (
        {"manifest_root": ROOT, "parent": {"version": 1, "extra": 1}},
        'manifest.parent has unknown field "extra"',
    ),
    (
        {"manifest_root": ROOT, "diff": {"added": 1, "extra": 1}},
        'manifest.diff has unknown field "extra"',
    ),
]


@pytest.mark.parametrize("document,reason", _UNKNOWN_FIELD_BLOBS)
def test_refuses_unknown_manifest_fields(document, reason):
    blob = json.dumps(document, sort_keys=True).encode()
    with pytest.raises(BindingError, match=reason.replace("[", "\\[").replace("]", "\\]")):
        bind_manifest(_proof(blob), blob)
