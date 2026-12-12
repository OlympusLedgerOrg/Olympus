# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared differential bundle fixtures (Phase 3 PR-5): verdict, exit code
and reason must agree across the JS, Rust and Python bundle verifiers.

Every case needs the SLH-DSA + Ed25519 signature legs, so the suite runs
only when ``OLYMPUS_TEST_OPENSSL`` names an OpenSSL 3.5+ executable.
"""

import json
import os
from pathlib import Path

import pytest
from olympus_manifest.checkpoint_bundle import (
    InvalidBundle,
    parse_anchor_pin,
    verify_bundle,
)

FIXTURES = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "verifiers/test_vectors/checkpoint_bundle_v7_vectors.json"
    ).read_text(encoding="utf-8")
)


def test_bundle_v7_differential_fixtures():
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    for case in FIXTURES["cases"]:
        pin = parse_anchor_pin(case["anchor_pin"]) if case["anchor_pin"] else None
        if case["expect_verdict"] == "INVALID":
            with pytest.raises(InvalidBundle) as caught:
                verify_bundle(case["bundle"], pinned, pin, openssl=openssl)
            assert case["expect_reason"] in str(caught.value), case["name"]
        else:
            result = verify_bundle(case["bundle"], pinned, pin, openssl=openssl)
            assert result.verdict == case["expect_verdict"], case["name"]
            assert result.reason == case["expect_reason"], case["name"]
