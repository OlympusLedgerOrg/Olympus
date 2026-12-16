# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import publish_checkpoint as pub


class PublisherTests(unittest.TestCase):
    def test_disabled(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OLYMPUS_CHECKPOINT_PUBLISH_")}
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("publish_checkpoint.py"))],
            env=env, check=True, text=True, capture_output=True,
        )
        self.assertEqual(result.stdout, "Checkpoint publisher disabled.\n")

    def test_layout_and_detached_encoding(self):
        self.assertEqual(pub.archive_location(1, "json"), "checkpoints/00000000000000000001.json")
        self.assertEqual(pub.archive_location(1, "ots"), "checkpoints/00000000000000000001.ots")
        self.assertEqual(pub.detached("01" * 32, b"tree"), pub.MAGIC + b"\x01\x08" + b"\x01"*32 + b"tree")

    def test_preserves_wire_item(self):
        raw = b'{ "shardId":"s", "checkpoints": [{ "checkpointId": "a", "shardId":"s" }] }'
        self.assertEqual(pub.monitor_item(raw, "a", "s")[1], b'{ "checkpointId": "a", "shardId":"s" }')
        with self.assertRaisesRegex(ValueError, "absent or ambiguous"):
            pub.monitor_item(raw, "b", "s")

    def test_refuses_different_contents(self):
        files = {pub.archive_location(1, "json"): b"original", pub.archive_location(1, "ots"): b"p"}
        self.assertEqual(pub.inspect_slots(files, 1, files.__getitem__, b"original", b"p", {}, None), (False, None))
        for entry, proof in ((b"changed", b"p"), (b"original", b"changed")):
            with self.assertRaisesRegex(ValueError, "ARCHIVE CONFLICT"):
                pub.inspect_slots(files, 1, files.__getitem__, entry, proof, {}, None)

    def test_no_skip_or_unpinned_start(self):
        pin = "b" * 64
        item = {"priorRoot": pin, "shardId": "s", "size": "7"}
        with self.assertRaisesRegex(ValueError, "not the next"):
            pub.inspect_slots({}, 2, None, b"j", b"p", item, pin)
        with self.assertRaisesRegex(ValueError, "independently pinned"):
            pub.inspect_slots({}, 1, None, b"j", b"p", item, None)
        self.assertEqual(pub.inspect_slots({}, 1, None, b"j", b"p", item, pin), (True, None))
        pair = {
            pub.archive_location(1, "json"): json.dumps(
                {"shardId": "s", "size": "5", "snapshotRoot": pin}
            ).encode(),
            pub.archive_location(1, "ots"): b"p",
        }
        self.assertEqual(pub.inspect_slots(pair, 2, pair.__getitem__, b"j", b"p", item, None),
                         (True, (5, pin)))
        item["size"] = "6"
        self.assertEqual(pub.inspect_slots(pair, 2, pair.__getitem__, b"j", b"p", item, None), (True, None))
        item["priorRoot"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "predecessor mismatch"):
            pub.inspect_slots(pair, 2, pair.__getitem__, b"j", b"p", item, None)

    def test_gap_requests_exact_sizes_and_verifies_archived_anchor(self):
        pin, digest = "b" * 64, "c" * 64
        with TemporaryDirectory() as workdir, patch.object(pub, "download", return_value=b"proof") as download:
            with patch.object(pub.subprocess, "run") as verify:
                verify.return_value.stdout = digest.encode()
                self.assertEqual(pub.verify_gap("node", "key", "s", 7, (5, pin), ["verifier"],
                                            digest, workdir, {}), b"proof")
                download.assert_called_once_with(
                    "node", "key", "/monitor/checkpoints/consistency?shard_id=s&prior_size=5&size=7",
                    limit=pub.MAX_CONSISTENCY_BYTES,
                )
                cmd = verify.call_args.args[0]
                self.assertEqual(cmd[:4], ["verifier", "--anchor", f"5:{pin}", "--consistency-proof"])
                self.assertEqual(Path(cmd[4]).read_bytes(), b"proof")
                reason = b"ERROR: consistency verification failed: consistency_digest_mismatch"
                verify.side_effect = subprocess.CalledProcessError(1, cmd, stderr=reason)
                with self.assertRaises(subprocess.CalledProcessError) as rejected:
                    pub.verify_gap("node", "key", "s", 7, (5, pin), ["verifier"], digest, workdir, {})
                self.assertEqual(rejected.exception.returncode, 1)
                self.assertEqual(rejected.exception.stderr, reason)


if __name__ == "__main__":
    unittest.main()
