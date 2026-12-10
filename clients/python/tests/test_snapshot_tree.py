# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""The Python snapshot-tree port must reproduce every hash in the shared
ADR-0048 step 4 vectors and reject each negative for its pinned reason."""

import json
from pathlib import Path

import pytest

from olympus_manifest import snapshot_tree as tree

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[3] / "verifiers/test_vectors/snapshot_tree_vectors.json"
    ).read_text()
)


def b(h: str) -> bytes:
    return bytes.fromhex(h)


def test_hashes_match():
    assert [h.hex() for h in tree.empty_hashes()] == VECTORS["empty_hashes"]
    for c in VECTORS["leaf_cases"]:
        assert tree.leaf_hash(b(c["content_hash"]), b(c["original_root"])).hex() == c["leaf"]
    for c in VECTORS["node_cases"]:
        assert tree.node_hash(b(c["left"]), b(c["right"])).hex() == c["node"]
    for c in VECTORS["root_statement_cases"]:
        got = tree.root_statement(
            c["shard_id"], b(c["snapshot_root"]), c["size"], c["signed_at_unix"]
        )
        assert got.hex() == c["statement"]


def test_every_tree_path_verifies():
    for t in VECTORS["trees"]:
        for p in t["paths"]:
            leaf = tree.leaf_hash(b(p["content_hash"]), b(p["original_root"]))
            assert leaf.hex() == p["leaf"]
            tree.verify_inclusion(
                leaf, [b(s) for s in p["siblings"]], p["bits"], p["index"], t["size"], b(t["root"])
            )


def _check(case, run):
    if case["expect_error"] is None:
        run()
        return
    with pytest.raises(tree.SnapshotTreeError) as err:
        run()
    assert err.value.code == case["expect_error"], case["note"]


@pytest.mark.parametrize("case", VECTORS["inclusion_cases"], ids=lambda c: c["note"])
def test_inclusion_case(case):
    _check(
        case,
        lambda: tree.verify_inclusion(
            b(case["leaf"]),
            [b(s) for s in case["siblings"]],
            case["bits"],
            case["index"],
            case["size"],
            b(case["root"]),
        ),
    )


@pytest.mark.parametrize("case", VECTORS["append_cases"], ids=lambda c: c["note"])
def test_append_case(case):
    _check(
        case,
        lambda: tree.verify_append(
            b(case["leaf"]),
            [b(s) for s in case["siblings"]],
            case["bits"],
            case["index"],
            case["size"],
            b(case["prior_root"]),
            b(case["root"]),
        ),
    )
