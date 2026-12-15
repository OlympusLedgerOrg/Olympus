# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from publish_checkpoint import MAGIC, archive_location, detached, inspect_slots, monitor_item


class PublisherTests(unittest.TestCase):
    def test_disabled(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OLYMPUS_CHECKPOINT_PUBLISH_")}
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("publish_checkpoint.py"))],
            env=env, check=True, text=True, capture_output=True,
        )
        self.assertEqual(result.stdout, "Checkpoint publisher disabled.\n")

    def test_layout_and_detached_encoding(self):
        self.assertEqual(archive_location(1, "json"), "checkpoints/00000000000000000001.json")
        self.assertEqual(archive_location(1, "ots"), "checkpoints/00000000000000000001.ots")
        self.assertEqual(detached("01" * 32, b"tree"), MAGIC + b"\x01\x08" + b"\x01"*32 + b"tree")

    def test_preserves_wire_item(self):
        raw = b'{ "shardId":"s", "checkpoints": [{ "checkpointId": "a", "shardId":"s" }] }'
        self.assertEqual(monitor_item(raw, "a", "s")[1], b'{ "checkpointId": "a", "shardId":"s" }')
        with self.assertRaisesRegex(ValueError, "absent or ambiguous"):
            monitor_item(raw, "b", "s")

    def test_refuses_different_contents(self):
        files = {archive_location(1, "json"): b"original", archive_location(1, "ots"): b"p"}
        self.assertFalse(inspect_slots(files, 1, files.__getitem__, b"original", b"p", {}, None))
        for entry, proof in ((b"changed", b"p"), (b"original", b"changed")):
            with self.assertRaisesRegex(ValueError, "ARCHIVE CONFLICT"):
                inspect_slots(files, 1, files.__getitem__, entry, proof, {}, None)

    def test_no_skip_or_unpinned_start(self):
        item = {"priorRoot": "b", "shardId": "s", "size": "7"}
        with self.assertRaisesRegex(ValueError, "not the next"):
            inspect_slots({}, 2, None, b"j", b"p", item, "b")
        with self.assertRaisesRegex(ValueError, "independently pinned"):
            inspect_slots({}, 1, None, b"j", b"p", item, None)
        self.assertTrue(inspect_slots({}, 1, None, b"j", b"p", item, "b"))
        pair = {
            archive_location(1, "json"): json.dumps(
                {"shardId": "s", "size": "5", "snapshotRoot": "b"}
            ).encode(),
            archive_location(1, "ots"): b"p",
        }
        with self.assertRaisesRegex(ValueError, "predecessor mismatch"):
            inspect_slots(pair, 2, pair.__getitem__, b"j", b"p", item, None)
        item["size"] = "6"
        self.assertTrue(inspect_slots(pair, 2, pair.__getitem__, b"j", b"p", item, None))


if __name__ == "__main__":
    unittest.main()
