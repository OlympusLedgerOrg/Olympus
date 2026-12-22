# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock

import pytest
import requests
from olympus_manifest import OlympusClient
from olympus_manifest.client import _is_loopback


def test_fetch_proof_uses_signed_inclusion_route(monkeypatch):
    content_hash = "ab" * 32
    evidence = {"contentHash": content_hash, "recordLeaf": "01" * 32, "checkpoint": {"size": "1"}}
    client = OlympusClient("http://127.0.0.1:16377/", api_key="unused-on-public-route")
    http = Mock()
    http.get.return_value.json.return_value = evidence
    monkeypatch.setattr(client, "_requests", lambda: http)
    assert client.fetch_proof(content_hash) is evidence
    http.get.assert_called_once_with(
        f"http://127.0.0.1:16377/ingest/records/hash/{content_hash}/inclusion",
        timeout=60,
        proxies={"http": None, "https": None, "all": None},
    )
    http.get.return_value.raise_for_status.assert_called_once_with()


def test_fetch_proof_propagates_pending(monkeypatch):
    client = OlympusClient("http://127.0.0.1:16377")
    http = Mock()
    response = requests.Response()
    response.status_code = 503
    http.get.return_value.raise_for_status.side_effect = requests.HTTPError(
        "checkpoint pending", response=response
    )
    monkeypatch.setattr(client, "_requests", lambda: http)
    with pytest.raises(requests.HTTPError) as error:
        client.fetch_proof("ab" * 32)
    assert error.value.response.status_code == 503
    http.get.return_value.json.assert_not_called()


@pytest.fixture()
def http_server():
    """Start servers that record the request lines they receive."""
    servers = []

    def start():
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("content-length", 0)))
                seen.append(self.path)
                self.send_response(200)
                self.send_header("content-length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST = _answer

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}", seen

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_a_local_node_is_reached_without_the_system_proxy(http_server, monkeypatch, tmp_path):
    # The API key and manifest for a node on this machine must not pass through
    # a configured system proxy.
    node, node_seen = http_server()
    proxy, proxy_seen = http_server()
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, proxy)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"dataset_id": "demo", "version": 1}))

    client = OlympusClient(node, api_key="secret")
    client.commit(str(manifest))
    client.fetch_proof("ab" * 32)
    assert len(node_seen) == 2
    assert proxy_seen == []

    # Control: a node elsewhere still goes through the configured proxy.
    OlympusClient("http://node.invalid").fetch_proof("ab" * 32)
    assert len(proxy_seen) == 1


def test_only_this_machine_is_loopback():
    for local in (
        "http://localhost:3000",
        "http://LOCALHOST",
        "http://node.localhost",
        "http://127.9.9.9",
        "http://[::1]:3000",
    ):
        assert _is_loopback(local), local
    for remote in (
        "https://node.example",
        "http://notlocalhost",
        "http://127.0.0.1.example",
        "http://localhost@node.example",
        "http://10.0.0.1",
        "http://[broken",
        "",
    ):
        assert not _is_loopback(remote), remote
