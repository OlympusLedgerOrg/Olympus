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



@pytest.mark.parametrize("case", VECTORS["consistency_cases"], ids=lambda c: c["note"])
def test_consistency_case(case):
    _check(
        case,
        lambda: tree.verify_consistency(
            case["shard_id"],
            case["prior_size"],
            b(case["prior_root"]),
            case["size"],
            b(case["root"]),
            [b(n) for n in case["nodes"]],
            b(case["digest"]),
        ),
    )


def test_consistency_exhaustive_small_sizes():
    """All m <= n <= 64 against brute-force roots (test-local generation)."""
    from blake3 import blake3

    leaves = [
        tree.leaf_hash(blake3(f"content-{i}".encode()).digest(), blake3(f"original-{i}".encode()).digest())
        for i in range(64)
    ]
    empty = tree.empty_hashes()

    def root_of(ls):
        level = list(ls)
        for d in range(tree.SNAPSHOT_DEPTH):
            if not level:
                return empty[tree.SNAPSHOT_DEPTH]
            level = [
                tree.node_hash(level[i], level[i + 1] if i + 1 < len(level) else empty[d])
                for i in range(0, len(level), 2)
            ]
        return level[0]

    def cover(a, end):
        out, pos = [], a
        while pos < end:
            h = tree.SNAPSHOT_DEPTH if pos == 0 else (pos & -pos).bit_length() - 1
            while pos + (1 << h) > end:
                h -= 1
            out.append((pos, h))
            pos += 1 << h
        return out

    def subtree(start, h):
        level = leaves[start : start + (1 << h)]
        while len(level) > 1:
            level = [tree.node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]

    for n in range(65):
        for m in range(n + 1):
            prior_root, root = root_of(leaves[:m]), root_of(leaves[:n])
            nodes = [] if m == n else [subtree(s, h) for s, h in cover(0, m) + cover(m, n)]
            assert len(nodes) <= 2 * tree.SNAPSHOT_DEPTH, (m, n)
            digest = tree.consistency_digest("files", m, prior_root, n, root, nodes)
            tree.verify_consistency("files", m, prior_root, n, root, nodes, digest)
