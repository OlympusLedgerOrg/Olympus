# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

from olympus_manifest import snapshot


def test_snapshot_and_append_positions():
    indices = [1, 0, 1] + [0] * 17
    assert snapshot.snapshot_path_matches_index(indices, 5, 9)
    assert snapshot.append_path_matches_index(indices, 5, 6)

    # Each rejection names the guard that must be responsible for it, so a pass
    # for the wrong reason (another guard firing first) is visible.
    assert not snapshot.append_path_matches_index(
        indices, 5, 7
    ), "an append that moves the size by more than one must be rejected"
    assert not snapshot.snapshot_path_matches_index(
        indices, 5, 5
    ), "an index equal to the size must be rejected"
    assert not snapshot.snapshot_path_matches_index(
        indices, 5, (1 << 20) + 1
    ), "a size above the depth-20 capacity must be rejected"
    assert not snapshot.snapshot_path_matches_index(
        indices[:-1], 5, 9
    ), "a path shorter than the depth must be rejected"

    indices[1] ^= 1
    assert not snapshot.snapshot_path_matches_index(
        indices, 5, 9
    ), "a direction bit that disagrees with the index must be rejected"
    assert not snapshot.append_path_matches_index(
        indices, 5, 6
    ), "the same bit mismatch must be rejected on the append path"

    indices[1] = False
    assert not snapshot.snapshot_path_matches_index(
        indices, 5, 9
    ), "a bool equal to the index bit is not an int direction bit"
