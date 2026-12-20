# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
from unittest.mock import Mock

import pytest
import requests
from olympus_manifest import OlympusClient


def test_fetch_proof_uses_signed_inclusion_route(monkeypatch):
    content_hash = "ab" * 32
    evidence = {"contentHash": content_hash, "recordLeaf": "01" * 32, "checkpoint": {"size": "1"}}
    client = OlympusClient("http://127.0.0.1:16377/", api_key="unused-on-public-route")
    http = Mock()
    http.get.return_value.json.return_value = evidence
    monkeypatch.setattr(client, "_requests", lambda: http)
    assert client.fetch_proof(content_hash) is evidence
    http.get.assert_called_once_with(
        f"http://127.0.0.1:16377/ingest/records/hash/{content_hash}/inclusion", timeout=60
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
