# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request

import export_bitcoin_provider_headers as provider
from export_bitcoin_headers import write

ENTRY = json.loads((Path(__file__).parent.parent /
                    "verifiers/rust/tests/fixtures/bitcoin_headers.json").read_text())["headers"][0]
HEIGHT = ENTRY["height"]
BLOCK = ENTRY["block_hash_hex"]
HEADER = ENTRY["header_hex"]


class Pair:
    def __init__(self):
        self.cs_tip = self.bs_tip = HEIGHT + 6
        self.cs_hash = self.bs_hash = BLOCK
        self.cs_header = self.bs_header = HEADER
        self.cs_conf = 7
        self.bs_best_chain = True
        self.cs_chain = "main"
        self.calls = []

    def rpc(self, method, *params):
        self.calls.append((method, params))
        if method == "getblockchaininfo":
            return {"chain": self.cs_chain, "initialblockdownload": False, "blocks": self.cs_tip}
        if method == "getblockhash":
            return self.cs_hash
        if method == "getblockheader":
            if not params[1]:
                return self.cs_header
            return {"hash": BLOCK, "height": HEIGHT, "confirmations": self.cs_conf}
        raise AssertionError()

    def explorer(self, path):
        self.calls.append(path)
        if path == "/blocks/tip/height":
            return str(self.bs_tip)
        if path == f"/block-height/{HEIGHT}":
            return self.bs_hash
        if path == f"/block/{BLOCK}/header":
            return self.bs_header
        if path == f"/block/{BLOCK}/status":
            return json.dumps({"height": HEIGHT, "in_best_chain": self.bs_best_chain})
        raise AssertionError()

    def export(self):
        return provider.export_pair(self.rpc, self.explorer, HEIGHT, HEIGHT)


class PairTests(unittest.TestCase):
    def test_agreement_and_byte_bound_provenance(self):
        pair = Pair()
        manifest, provenance = pair.export()
        self.assertEqual(manifest, {"schema_version": 1, "network": "bitcoin-mainnet", "headers": [ENTRY]})
        self.assertFalse(provenance["independent_full_node_validation"])
        self.assertEqual(provenance["source"], "chainstack-and-blockstream")
        self.assertEqual(provenance["confirmations"][0]["blockstream_confirmations_observed"], 7)
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "headers.json"
            write(manifest, file)
            self.assertEqual(hashlib.sha256(file.read_bytes()).hexdigest(), provenance["manifest_sha256"])
        self.assertEqual(pair.calls.count(("getblockhash", (HEIGHT,))), 2)
        self.assertEqual(pair.calls.count(f"/block-height/{HEIGHT}"), 2)

    def test_reject_hash_header_chain_confirmation_and_nonmainnet(self):
        for field, value in [
            ("bs_hash", "00" * 32), ("bs_header", "00" * 80), ("cs_chain", "signet"),
            ("cs_conf", 5), ("bs_tip", HEIGHT + 4), ("cs_tip", HEIGHT + 4),
            ("bs_best_chain", False), ("cs_tip", True), ("cs_conf", -1),
        ]:
            with self.subTest(field=field):
                pair = Pair()
                setattr(pair, field, value)
                with self.assertRaises(ValueError):
                    pair.export()

    def test_matching_bad_hash_and_pow_rejected(self):
        pair = Pair()
        pair.cs_header = pair.bs_header = "00" * 80
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            pair.export()
        raw = bytearray.fromhex(HEADER)
        raw[72:76] = (0x207fffff).to_bytes(4, "little")
        bad_hash = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
        with self.assertRaisesRegex(ValueError, "PoW target"):
            provider.validate_header(raw.hex(), bad_hash)

    def test_final_reorg_and_lost_provider_rejected(self):
        pair = Pair()
        old_rpc = pair.rpc
        calls = 0
        def rpc(method, *params):
            nonlocal calls
            if method == "getblockhash":
                calls += 1
                if calls == 2:
                    return "00" * 32
            return old_rpc(method, *params)
        with self.assertRaises(ValueError):
            provider.export_pair(rpc, pair.explorer, HEIGHT, HEIGHT)
        def failed(_path):
            raise ValueError("offline")
        with self.assertRaises(ValueError):
            provider.export_pair(pair.rpc, failed, HEIGHT, HEIGHT)

    def test_credential_never_in_error_or_blockstream_request(self):
        endpoint = "https://bitcoin-mainnet.core.chainstack.com/fake-private-token"
        def failed(req, _provider):
            raise OSError(req.full_url)
        with self.assertRaises(ValueError) as result:
            provider.chainstack(endpoint, failed)("getblockhash", HEIGHT)
        self.assertNotIn("fake-private-token", str(result.exception))
        urls = []
        def fetch(req, label):
            urls.append((req.full_url, label))
            return str(HEIGHT)
        self.assertEqual(provider.blockstream(fetch)("/blocks/tip/height"), str(HEIGHT))
        self.assertEqual(urls, [("https://blockstream.info/api/blocks/tip/height", "Blockstream")])

    def test_reject_non_https_userinfo_redirect_and_unknown_host(self):
        for url in [
            "http://bitcoin-mainnet.core.chainstack.com/token",
            "https://user:pass@bitcoin-mainnet.core.chainstack.com/token",
            "https://bitcoin-mainnet.core.chainstack.com.evil.example/token",
            "https://bitcoin-mainnet.core.chainstack.com/token?key=secret",
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                provider.chainstack(url)
        req = Request("https://bitcoin-mainnet.core.chainstack.com/fake-token")
        self.assertIsNone(provider.NoRedirect().redirect_request(
            req, None, 302, "redirect", {}, "https://evil.example"))
        with patch.object(provider, "build_opener") as opener:
            opener.return_value.open.side_effect = OSError(req.full_url)
            with self.assertRaises(ValueError) as exc:
                provider.transport(req, "Chainstack")
            self.assertNotIn("fake-token", str(exc.exception))

    def test_duplicate_and_error_rpc_rejected(self):
        endpoint = "https://bitcoin-mainnet.core.chainstack.com/fake-token"
        for raw in ['{"id":1,"result":1,"result":2,"error":null}',
                    '{"id":2,"result":1,"error":null}',
                    '{"id":1,"result":1,"error":{"message":"secret"}}']:
            with self.assertRaises(ValueError):
                provider.chainstack(endpoint, lambda *_: raw)("getblockhash", HEIGHT)

    def test_chainstack_explicit_v2_and_legacy_success_envelopes(self):
        endpoint = "https://bitcoin-mainnet.core.chainstack.com/fake-token"
        for raw in (
            '{"id":1,"result":7,"error":null}',
            '{"jsonrpc":"1.0","id":1,"result":7,"error":null}',
            '{"jsonrpc":"2.0","id":1,"result":7}',
        ):
            with self.subTest(raw=raw):
                self.assertEqual(provider.chainstack(endpoint, lambda *_: raw)("getblockhash", HEIGHT), 7)

    def test_chainstack_rejects_ambiguous_envelopes(self):
        endpoint = "https://bitcoin-mainnet.core.chainstack.com/fake-token"
        for raw in (
            '{"id":1,"result":7}',
            '{"jsonrpc":"1.0","id":1,"result":7}',
            '{"jsonrpc":"2.0","id":1,"result":7,"error":null}',
            '{"jsonrpc":"2.0","id":1,"result":7,"error":{"code":-1}}',
            '{"jsonrpc":"2.0","id":1,"error":{"code":-1}}',
            '{"jsonrpc":"2.0","id":true,"result":7}',
            '{"jsonrpc":"2.0","id":"1","result":7}',
            '{"jsonrpc":"2.0","id":2,"result":7}',
            '{"jsonrpc":"2.0","result":7}',
            '{"jsonrpc":"3.0","id":1,"result":7,"error":null}',
            '{"jsonrpc":null,"id":1,"result":7,"error":null}',
            '{"jsonrpc":"2.0","jsonrpc":"1.0","id":1,"result":7}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                provider.chainstack(endpoint, lambda *_: raw)("getblockhash", HEIGHT)

    def test_range_limit_before_any_network(self):
        pair = Pair()
        with self.assertRaises(ValueError):
            provider.export_pair(pair.rpc, pair.explorer, HEIGHT, HEIGHT + 100)
        self.assertEqual(pair.calls, [])


if __name__ == "__main__":
    unittest.main()
