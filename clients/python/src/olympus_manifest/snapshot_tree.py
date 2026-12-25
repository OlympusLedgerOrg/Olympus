# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""ADR-0048 step 4 BLAKE3 snapshot tree: an independent port of
``olympus_crypto::snapshot_tree``.

::

    leaf           = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
    node           = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
    empty[0]       = BLAKE3("OLY:SNAP:EMPTY:V1"), empty[d+1] = node(empty[d], empty[d])
    root_statement = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
                            || u64be(size) || u64be(signed_at_unix))

Failures raise :class:`SnapshotTreeError` whose ``code`` matches the producer
crate's, in the order the shared vectors pin: path length, direction bits,
index, size, root.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence

from .hashing import b3, length_prefixed

SNAPSHOT_DEPTH = 32  # ADR-0050
SNAPSHOT_CAPACITY = 1 << SNAPSHOT_DEPTH

LEAF_DOMAIN = b"OLY:SNAP:LEAF:V1"
NODE_DOMAIN = b"OLY:SNAP:NODE:V1"
EMPTY_DOMAIN = b"OLY:SNAP:EMPTY:V1"
ROOT_DOMAIN_V3 = b"OLY:SNAP:ROOT:V3"
CONSISTENCY_DOMAIN_V1 = b"OLY:SNAP:CONSISTENCY:V1"


class SnapshotTreeError(ValueError):
    """A path or append transition was refused; ``code`` names the rule."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _hash32(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise TypeError(f"{name} must be 32 bytes")
    return value


def _u64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"not a u64: {value!r}")
    return struct.pack(">Q", value)


def leaf_hash(content_hash: bytes, original_root: bytes) -> bytes:
    """The leaf for one record."""
    return b3(
        LEAF_DOMAIN,
        length_prefixed(_hash32(content_hash, "content_hash")),
        length_prefixed(_hash32(original_root, "original_root")),
    )


def node_hash(left: bytes, right: bytes) -> bytes:
    """An internal node."""
    return b3(NODE_DOMAIN, _hash32(left, "left"), _hash32(right, "right"))


def empty_hashes() -> list[bytes]:
    """Empty-subtree roots for heights 0 to 32."""
    out = [b3(EMPTY_DOMAIN)]
    for d in range(SNAPSHOT_DEPTH):
        out.append(node_hash(out[d], out[d]))
    return out


def root_statement(shard_id: str, snapshot_root: bytes, size: int, signed_at_unix: int) -> bytes:
    """The checkpoint's statement over a snapshot root."""
    return b3(
        ROOT_DOMAIN_V3,
        length_prefixed(shard_id.encode("utf-8")),
        length_prefixed(_hash32(snapshot_root, "snapshot_root")),
        _u64(size),
        _u64(signed_at_unix),
    )


def _check_shape(siblings: Sequence[bytes], bits: Sequence[int], index: int) -> None:
    if len(siblings) != SNAPSHOT_DEPTH or len(bits) != SNAPSHOT_DEPTH:
        raise SnapshotTreeError(
            "path_length",
            f"{len(siblings)} siblings and {len(bits)} bits; both must be {SNAPSHOT_DEPTH}",
        )
    derived = 0
    for level, bit in enumerate(bits):
        if type(bit) is not int or bit not in (0, 1):
            raise SnapshotTreeError("invalid_direction_bit", f"level {level}")
        derived |= bit << level
    if derived != index:
        raise SnapshotTreeError("index_mismatch", f"bits encode {derived}, claimed {index}")


def _check_size(size: int) -> None:
    if type(size) is not int or size < 0:
        raise ValueError(f"bad size: {size!r}")
    if size > SNAPSHOT_CAPACITY:
        raise SnapshotTreeError("size_too_large", f"size {size}")


def _check_canonical_padding(siblings: Sequence[bytes], index: int, size: int) -> None:
    """Canonical empty padding where this path proves it.

    A sibling subtree whose slot range starts at or after ``size`` must
    be ``empty[level]``. Straddling sibling ranges cannot be decomposed
    from one path.
    """
    empty = empty_hashes()
    for level, sibling in enumerate(siblings):
        sibling_start = ((index >> level) ^ 1) << level
        if sibling_start >= size and _hash32(sibling, "sibling") != empty[level]:
            raise SnapshotTreeError(
                "non_canonical_padding",
                f"sibling at level {level} covers only slots at or after size {size}",
            )


def _check_no_empty_in_occupied(
    leaf: bytes, siblings: Sequence[bytes], index: int, size: int
) -> None:
    """No empty-slot value where the path claims an occupied slot.

    The leaf must not be ``empty[0]``, and a sibling whose range starts
    below ``size`` must not be ``empty[level]``. Without this a signer can
    append ``empty[0]`` and present one root at two sizes (deep audit
    C1-P3-2).
    """
    empty = empty_hashes()
    if _hash32(leaf, "leaf") == empty[0]:
        raise SnapshotTreeError("empty_leaf", "leaf is the empty-slot value")
    for level, sibling in enumerate(siblings):
        sibling_start = ((index >> level) ^ 1) << level
        if sibling_start < size and _hash32(sibling, "sibling") == empty[level]:
            raise SnapshotTreeError(
                "empty_occupied_node",
                f"sibling at height {level} covers occupied slots but is the empty subtree",
            )


def _fold(leaf: bytes, siblings: Sequence[bytes], bits: Sequence[int]) -> bytes:
    acc = _hash32(leaf, "leaf")
    for sib, bit in zip(siblings, bits):
        acc = node_hash(acc, sib) if bit == 0 else node_hash(sib, acc)
    return acc


def verify_inclusion(
    leaf: bytes,
    siblings: Sequence[bytes],
    bits: Sequence[int],
    index: int,
    size: int,
    root: bytes,
) -> None:
    """Raise unless ``leaf`` sits at ``index`` in the size-``size`` tree with ``root``."""
    _check_shape(siblings, bits, index)
    _check_size(size)
    if index >= size:
        raise SnapshotTreeError("index_out_of_range", f"index {index}, size {size}")
    _check_canonical_padding(siblings, index, size)
    _check_no_empty_in_occupied(leaf, siblings, index, size)
    if _fold(leaf, siblings, bits) != _hash32(root, "root"):
        raise SnapshotTreeError("root_mismatch", "path does not fold to the signed root")


def verify_append(
    leaf: bytes,
    siblings: Sequence[bytes],
    bits: Sequence[int],
    index: int,
    size: int,
    prior_root: bytes,
    new_root: bytes,
) -> None:
    """Raise unless appending ``leaf`` turns ``prior_root`` (size - 1) into ``new_root``."""
    _check_shape(siblings, bits, index)
    _check_size(size)
    if size == 0 or index != size - 1:
        raise SnapshotTreeError("not_append_position", f"index {index}, size {size}")
    _check_canonical_padding(siblings, index, size)
    _check_no_empty_in_occupied(leaf, siblings, index, size)
    if _fold(empty_hashes()[0], siblings, bits) != _hash32(prior_root, "prior_root"):
        raise SnapshotTreeError("prior_root_mismatch", "empty-leaf fold is not the prior root")
    if _fold(leaf, siblings, bits) != _hash32(new_root, "new_root"):
        raise SnapshotTreeError("root_mismatch", "path does not fold to the new root")


def _cover_positions(start: int, end: int) -> list[tuple[int, int]]:
    """Minimal aligned-subtree partition of ``[start, end)``.

    Positions derive from the range alone, never from the wire.
    """
    out: list[tuple[int, int]] = []
    pos = start
    while pos < end:
        height = SNAPSHOT_DEPTH if pos == 0 else (pos & -pos).bit_length() - 1
        while pos + (1 << height) > end:
            height -= 1
        out.append((pos, height))
        pos += 1 << height
    return out


def _fold_cover(nodes: Sequence[bytes], positions: list[tuple[int, int]], size: int) -> bytes:
    """Fold an ordered cover of ``[0, size)`` plus canonical empty padding."""
    empty = empty_hashes()
    stack: list[tuple[int, bytes]] = []

    def push(height: int, digest: bytes) -> None:
        while stack and stack[-1][0] == height:
            digest = node_hash(stack.pop()[1], digest)
            height += 1
        stack.append((height, digest))

    for node, (_, height) in zip(nodes, positions):
        push(height, _hash32(node, "node"))
    for _, height in _cover_positions(size, SNAPSHOT_CAPACITY):
        push(height, empty[height])
    return stack[0][1]


def consistency_digest(
    shard_id: str,
    prior_size: int,
    prior_root: bytes,
    size: int,
    root: bytes,
    nodes: Sequence[bytes],
) -> bytes:
    """Envelope digest binding shard, sizes, roots and nodes.

    Binds; does not authenticate — Phase 3 carries it over an
    authenticated channel or takes shard/roots from signed checkpoints.
    """
    return b3(
        CONSISTENCY_DOMAIN_V1,
        length_prefixed(shard_id.encode("utf-8")),
        _u64(prior_size),
        _u64(size),
        length_prefixed(_hash32(prior_root, "prior_root")),
        length_prefixed(_hash32(root, "root")),
        _u64(len(nodes)),
        *(_hash32(node, "node") for node in nodes),
    )


def verify_consistency(
    shard_id: str,
    prior_size: int,
    prior_root: bytes,
    size: int,
    root: bytes,
    nodes: Sequence[bytes],
    digest: bytes,
) -> None:
    """Raise unless the size-``size`` tree extends the prior tree.

    Frontier cover of ``[0, prior_size)`` then suffix cover of
    ``[prior_size, size)``; exact node count, envelope digest, no node
    equal to the empty subtree at its height (every node covers occupied
    slots), both folds with canonical empty padding. Roots must be
    authenticated.
    """
    _check_size(size)
    if type(prior_size) is int and prior_size > size:
        raise SnapshotTreeError(
            "consistency_size_order", f"prior size {prior_size} exceeds size {size}"
        )
    _check_size(prior_size)
    frontier = _cover_positions(0, prior_size)
    expected = (
        0
        if prior_size == size
        else len(frontier) + len(_cover_positions(prior_size, size))
    )
    if len(nodes) != expected:
        raise SnapshotTreeError(
            "consistency_node_count", f"{len(nodes)} nodes; sizes derive exactly {expected}"
        )
    want = consistency_digest(shard_id, prior_size, prior_root, size, root, nodes)
    if want != _hash32(digest, "digest"):
        raise SnapshotTreeError(
            "consistency_digest_mismatch",
            "envelope does not bind this shard, sizes, roots and nodes",
        )
    if prior_size == size:
        # The empty proof never folds, so a size-0 prior root is checked
        # against the canonical empty root here, not left to the fold.
        if prior_size == 0 and _hash32(prior_root, "prior_root") != empty_hashes()[
            SNAPSHOT_DEPTH
        ]:
            raise SnapshotTreeError(
                "prior_root_mismatch", "size-0 prior root is not the empty root"
            )
        if _hash32(prior_root, "prior_root") != _hash32(root, "root"):
            raise SnapshotTreeError("root_mismatch", "equal sizes, different roots")
        return
    suffix = _cover_positions(prior_size, size)
    empty = empty_hashes()
    for i, (node, (_, height)) in enumerate(zip(nodes, frontier + suffix)):
        if _hash32(node, "node") == empty[height]:
            raise SnapshotTreeError(
                "empty_occupied_node",
                f"node {i} at height {height} covers occupied slots but is the empty subtree",
            )
    if _fold_cover(nodes[: len(frontier)], frontier, prior_size) != _hash32(
        prior_root, "prior_root"
    ):
        raise SnapshotTreeError(
            "prior_root_mismatch", "frontier does not fold to the prior root"
        )
    positions = frontier + suffix
    if _fold_cover(nodes, positions, size) != _hash32(root, "root"):
        raise SnapshotTreeError(
            "root_mismatch", "frontier+suffix does not fold to the root"
        )
