# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

import export_bitcoin_headers as exporter

FIXTURE = Path(__file__).parent.parent / "verifiers/rust/tests/fixtures/bitcoin_headers.json"


def block_hash(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


class FakeNode:
    """A made-up chain of 20 linked headers, blocks 0 to 19."""

    def __init__(self, **info):
        self.info = {"chain": "main", "blocks": 19, "initialblockdownload": False, **info}
        self.hashes, self.headers = [], {}
        previous = bytes(32)
        for height in range(20):
            raw = bytes(4) + previous + bytes([height]) * 44
            self.hashes.append(block_hash(raw))
            self.headers[self.hashes[-1]] = raw.hex()
            previous = bytes.fromhex(self.hashes[-1])[::-1]

    def __call__(self, method, *args):
        if method == "getblockchaininfo":
            return json.dumps(self.info)
        if method == "getblockhash":
            return self.hashes[int(args[0])]
        assert method == "getblockheader" and args[1] == "false"
        return self.headers[args[0]]


class ExportTests(unittest.TestCase):
    def refused(self, reason, node, *heights):
        with self.assertRaisesRegex(ValueError, reason):
            exporter.export(node, *heights)

    def test_exports_up_to_the_newest_confirmed_block(self):
        node = FakeNode()
        manifest = exporter.export(node, 10)
        self.assertEqual((manifest["schema_version"], manifest["network"]), (1, "bitcoin-mainnet"))
        self.assertEqual([h["height"] for h in manifest["headers"]], [10, 11, 12, 13, 14])
        self.assertEqual([h["block_hash_hex"] for h in manifest["headers"]], node.hashes[10:15])

    def test_refuses_a_node_that_cannot_vouch_for_mainnet(self):
        self.refused("not Bitcoin mainnet", FakeNode(chain="signet"), 1)
        self.refused("first sync", FakeNode(initialblockdownload=True), 1)
        self.refused("started from a snapshot", FakeNode(backgroundvalidation={}), 1)

    def test_refuses_heights_it_should_not_export(self):
        self.refused("does not have 6 confirmations; the newest that does is 14", FakeNode(), 10, 15)
        self.refused("no blocks from 9 to 8", FakeNode(), 9, 8)
        self.refused("no blocks from -1 to 8", FakeNode(), -1, 8)
        self.refused("50001 headers is over", FakeNode(blocks=60_000), 0, 50_000)

    def test_refuses_a_header_that_does_not_match_its_hash(self):
        node = FakeNode()
        node.headers[node.hashes[12]] = node.headers[node.hashes[11]]
        self.refused("the header of block 12 hashes to", node, 10)

    def test_refuses_a_chain_that_changed_during_the_export(self):
        node, asked = FakeNode(), []

        def reorganized(method, *args):
            asked.append(method)
            if asked.count("getblockhash") == 2:
                return "00" * 32
            return node(method, *args)

        self.refused("switched to another chain", reorganized, 10)

    def test_command_line_writes_a_real_header(self):
        entry = json.loads(FIXTURE.read_text())["headers"][0]
        with TemporaryDirectory() as folder:
            fake = Path(folder) / "fake_cli.py"
            fake.write_text(
                "import json, sys\n"
                f"entry = {entry!r}\n"
                "answers = {\n"
                "    ('getblockchaininfo',): json.dumps({'chain': 'main', 'blocks': entry['height'] + 5,"
                " 'initialblockdownload': False}),\n"
                "    ('getblockhash', str(entry['height'])): entry['block_hash_hex'],\n"
                "    ('getblockheader', entry['block_hash_hex'], 'false'): entry['header_hex'],\n"
                "}\n"
                "print(answers[tuple(sys.argv[1:])])\n")
            out = Path(folder) / "headers.json"
            out.write_text("old")
            exporter.write(exporter.export(exporter.node([sys.executable, str(fake)]), entry["height"]), out)
            self.assertEqual(json.loads(out.read_text())["headers"], [entry])
            self.assertEqual(sorted(p.name for p in Path(folder).iterdir()), ["fake_cli.py", "headers.json"])

    @unittest.skipIf(os.name == "nt", "Windows has no such permission bits")
    def test_new_file_is_private_and_a_replaced_one_keeps_its_permissions(self):
        with TemporaryDirectory() as folder:
            out = Path(folder) / "headers.json"
            exporter.write({}, out)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            out.chmod(0o640)
            exporter.write({}, out)
            self.assertEqual(out.stat().st_mode & 0o777, 0o640)

    def test_names_a_missing_bitcoin_cli(self):
        self.refused("not found; pass its path", exporter.node(["no-such-bitcoin-cli"]), 1)


if __name__ == "__main__":
    unittest.main()
