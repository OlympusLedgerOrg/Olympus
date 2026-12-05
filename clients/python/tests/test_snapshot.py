# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

from olympus_manifest import snapshot


def test_snapshot_and_append_positions():
    indices = [1, 0, 1] + [0] * 17
    assert snapshot.snapshot_path_matches_index(indices, 5, 9)
    assert snapshot.append_path_matches_index(indices, 5, 6)
    assert not snapshot.append_path_matches_index(indices, 5, 7)
    assert not snapshot.snapshot_path_matches_index(indices, 5, 5)
    assert not snapshot.snapshot_path_matches_index(indices, 5, (1 << 20) + 1)
    assert not snapshot.snapshot_path_matches_index(indices[:-1], 5, 9)

    indices[1] ^= 1
    assert not snapshot.snapshot_path_matches_index(indices, 5, 9)
    assert not snapshot.append_path_matches_index(indices, 5, 6)

    indices[1] = False
    assert not snapshot.snapshot_path_matches_index(indices, 5, 9)
