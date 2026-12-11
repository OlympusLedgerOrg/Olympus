# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Cross-check ``bind_manifest`` against the real CLI's ``verify --manifest``.

Both sides must accept the same signed fixture bundle and refuse the same
tampered blob. The fixture is a genuine BJJ-signed ``olympus-proof-v1`` bundle
(snapshot digest signed with the deterministic test key); regenerate it with
``cargo test --test e2e regenerate_ledger_binding_fixtures -- --ignored`` in
``clients/cli``.

Skipped when no ``olympus`` binary is available (build ``clients/cli`` or point
``OLYMPUS_CLI`` at one).
"""

import json
import os
import pathlib
import shutil
import subprocess

import pytest
from blake3 import blake3

from olympus_manifest import BindingError, bind_manifest

CLI_DIR = pathlib.Path(__file__).resolve().parents[2] / "cli"
FIXTURES = CLI_DIR / "tests" / "fixtures"
PROOF = json.loads((FIXTURES / "ledger_bundle.json").read_text())
MANIFEST = (FIXTURES / "ledger_manifest.json").read_bytes()
# Public key for the deterministic test signer in regenerate_ledger_binding_fixtures.
# Keep this independent of the key claimed by the bundle being verified.
FIXTURE_AUTHORITY_PIN = (
    "10008904215758672712301921390103276914560970639198330003191798091575396537586,"
    "4248994950335582469565918396064301842621917648780630931308885212607957636924"
)


def _cli() -> str:
    override = os.environ.get("OLYMPUS_CLI")
    if override:
        return override
    local = CLI_DIR / "target" / "debug" / ("olympus.exe" if os.name == "nt" else "olympus")
    if local.is_file():
        return str(local)
    found = shutil.which("olympus")
    if not found:
        pytest.skip("no olympus CLI: build clients/cli or set OLYMPUS_CLI")
    return str(found)


def _verify(tmp_path: pathlib.Path, manifest_name: str) -> subprocess.CompletedProcess:
    (tmp_path / "ledger.json").write_text(json.dumps(PROOF))
    return subprocess.run(
        [
            _cli(),
            "verify",
            "ledger.json",
            "--manifest",
            manifest_name,
            "--authority-key",
            FIXTURE_AUTHORITY_PIN,
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )


def test_cli_and_bind_manifest_bind_the_same_blob(tmp_path):
    (tmp_path / "manifest.json").write_bytes(MANIFEST)
    result = _verify(tmp_path, "manifest.json")
    assert result.returncode == 0, result.stdout + result.stderr
    root = bind_manifest(PROOF, MANIFEST)
    assert (
        f"Manifest: BOUND to content_hash {PROOF['content_hash']} (manifest_root {root})"
        in result.stdout
    ), result.stdout


def test_cli_and_bind_manifest_refuse_the_same_tampered_blob(tmp_path):
    tampered = MANIFEST + b"\n"
    (tmp_path / "manifest.json").write_bytes(tampered)
    result = _verify(tmp_path, "manifest.json")
    combined = result.stdout + result.stderr
    assert result.returncode != 0, combined
    assert "is not the committed blob" in combined
    assert PROOF["content_hash"] in combined

    with pytest.raises(BindingError, match="not the committed blob") as refused:
        bind_manifest(PROOF, tampered)
    # Both sides quote the same computed digest for the same bytes.
    digest = blake3(tampered).hexdigest()
    assert digest in combined and digest in str(refused.value)
