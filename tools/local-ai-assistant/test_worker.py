# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from worker import Refusal, block_python_network, strict_object, validate_request, verify_asset

class RequestTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate_request({"device":"NPU","query":"address","lines":["test"]})[0], "NPU")

    def test_rejects_unknown_or_injected_devices(self):
        for device in ["AUTO", "HETERO:NPU,CPU", "../../bin", "GPU", "GPU.100", None]:
            with self.subTest(device=device), self.assertRaises(Refusal):
                validate_request({"device":device,"query":"address","lines":["test"]})

    def test_rejects_extra_fields_and_duplicates(self):
        with self.assertRaises(Refusal):
            validate_request({"device":"CPU","query":"x","lines":["y"],"path":"c:secret"})
        with self.assertRaises(Refusal):
            json.loads('{"device":"NPU","device":"CPU"}', object_pairs_hook=strict_object)

    def test_limits_utf8_and_line_count(self):
        for q, lines in [("x"*257, ["a"]), ("x", ["a"]*25), ("x", ["\u00e9"*257]), ("", ["a"]), ("x", [])]:
            with self.subTest(q=len(q), count=len(lines)), self.assertRaises(Refusal):
                validate_request({"device":"NPU", "query":q, "lines":lines})

    def test_socket_connections_are_blocked(self):
        block_python_network("socket.gethostname", ())
        with self.assertRaises(RuntimeError):
            block_python_network("socket.connect", ())
        with self.assertRaises(RuntimeError):
            block_python_network("socket.getaddrinfo", ())

    def test_tampered_model_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"model.bin"
            p.write_bytes(b"data")
            digest=hashlib.sha256(b"data").hexdigest()
            verify_asset(p, 4, digest)
            p.write_bytes(b"DATA")
            with self.assertRaises(Refusal):
                verify_asset(p, 4, digest)

if __name__ == "__main__":
    unittest.main()
