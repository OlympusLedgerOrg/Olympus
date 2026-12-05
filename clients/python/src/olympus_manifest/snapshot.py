# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Position checks for depth-20 Poseidon snapshot paths (ADR-0045)."""

from collections.abc import Sequence

_SNAPSHOT_DEPTH = 20


def snapshot_path_matches_index(indices: Sequence[int], index: int, size: int) -> bool:
    """Check leaf-to-root direction bits against the claimed leaf position.

    Callers also need to authenticate the snapshot and fold the path.
    """
    return (
        type(index) is int
        and type(size) is int
        and 0 <= index < size <= 1 << _SNAPSHOT_DEPTH
        and len(indices) == _SNAPSHOT_DEPTH
        and all(
            type(bit) is int and bit == ((index >> level) & 1)
            for level, bit in enumerate(indices)
        )
    )


def append_path_matches_index(
    indices: Sequence[int], previous_size: int, current_size: int
) -> bool:
    """Check that the path addresses the last leaf of a one-leaf append."""
    return (
        snapshot_path_matches_index(indices, previous_size, current_size)
        and previous_size + 1 == current_size
    )
