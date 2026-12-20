# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Exercise an installed SDK wheel and staged release CLI against disposable data."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from olympus_manifest import BindingError, OlympusClient, bind_manifest, hash_file
from requests import HTTPError

spec = importlib.util.spec_from_file_location(
    "isolated_drill", Path(__file__).with_name("isolated-drill.py")
)
assert spec is not None and spec.loader is not None
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)


def run(executable, cwd, args, *, reject=False):
    # Do not print command lines, input API keys, or live response bodies.
    result = subprocess.run(
        [str(executable), *map(str, args)], cwd=cwd, capture_output=True,
        text=True, timeout=180,
    )
    expected = 1 if reject else 0
    if result.returncode != expected:
        raise RuntimeError(f"{executable.name} {args[0]}: expected exit {expected}, got {result.returncode}")
    return result.stdout


def fetch_when_ready(client, content_hash):
    deadline = time.monotonic() + 180
    while True:
        try:
            return client.fetch_proof(content_hash)
        except HTTPError as err:
            if err.response is None or err.response.status_code != 503:
                raise RuntimeError("unexpected SDK fetch response") from None
            if time.monotonic() >= deadline:
                raise RuntimeError("checkpoint did not cover committed record in time") from None
            time.sleep(3)


def main():
    os.umask(0o077)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["no_proxy"] = os.environ["NO_PROXY"]
    cli = Path(sys.argv[1]).resolve(strict=True)
    python_cli = Path(sys.executable).with_name("olympus-py").resolve(strict=True)
    drill.API, drill.PG = 16379, 16544
    with tempfile.TemporaryDirectory(prefix="olympus-client-rehearsal-") as temporary:
        work = Path(temporary)
        signer = work / "checkpoint.key"
        output = subprocess.check_output(
            [str(drill.BIN / "olympus-pq-keygen"), "--purpose", "checkpoint", "--out", str(signer)],
            text=True,
        )
        pin = re.search(r"^public_key: ([a-f0-9]{128})$", output, re.M)[1]
        key_id = re.search(r"^key_id: ([a-f0-9]{64})$", output, re.M)[1]
        admin = secrets.token_hex(32)
        pins_json = json.dumps({key_id: pin})
        node_dir = work / "node"
        env = drill.boot_env(node_dir, signer, work / "revocation-epoch.pin", pins_json, admin)
        base = f"http://127.0.0.1:{drill.API}"
        dataset = work / "dataset"
        dataset.mkdir()
        (dataset / "doc.txt").write_text("Disposable rehearsal file\n", encoding="utf-8")
        with drill.running(node_dir, env):
            auth = drill.request(
                "/auth/admin/users", admin=admin,
                body=json.dumps({
                    "email": "client-rehearsal@example.com",
                    "password": secrets.token_urlsafe(30),
                    "name": "Client Rehearsal",
                    "scopes": ["read", "verify", "ingest", "commit", "write"],
                    "role": "user",
                }).encode(),
            )
            key = auth["api_key"]
            client = OlympusClient(base, api_key=key)
            evidence = []
            prior = None
            for version in (1, 2):
                manifest = work / f"manifest-{version}.json"
                index = work / f"index-{version}.json"
                # Distinct manifests built from actual local files.
                run(cli, work, ["build", "--data", dataset, "--dataset-id", "client-rehearsal",
                                "--version", version, "--created-at", 1760000000 + version,
                                "--out", manifest, "--index", index])
                content_hash = run(cli, work, ["hash", manifest]).split()[0]
                assert hash_file(str(manifest))[0] == content_hash
                if version == 1:
                    try:
                        OlympusClient(base).commit(str(manifest))
                    except HTTPError as err:
                        assert err.response is not None and err.response.status_code in (401, 403)
                    else:
                        raise RuntimeError("unauthenticated SDK commit succeeded")
                    stdout = run(cli, work, ["commit", "--manifest", manifest, "--server", base, "--api-key", key])
                    receipt = json.loads(next(line.split("node response:", 1)[1]
                                              for line in stdout.splitlines() if "node response:" in line))
                else:
                    receipt = client.commit(str(manifest), shard="files")
                assert receipt["content_hash"] == content_hash and receipt["shard_id"] == "files"
                proof = fetch_when_ready(client, content_hash)
                assert proof["proofId"] == receipt["proof_id"] and proof["contentHash"] == content_hash
                checkpoint = proof["checkpoint"]
                assert checkpoint["size"] == str(version) and checkpoint["keyIdHex"] == key_id
                if prior is not None:
                    assert checkpoint["priorRoot"] == prior
                prior = checkpoint["snapshotRoot"]
                from_sdk = work / f"sdk-evidence-{version}.json"
                from_sdk.write_text(json.dumps(proof), encoding="utf-8")
                from_cli = work / f"cli-evidence-{version}.json"
                run(cli, work, ["fetch", "--hash", content_hash, "--server", base, "--out", from_cli])
                assert json.loads(from_cli.read_text(encoding="utf-8")) == proof
                # The SDK binds bytes; the Rust CLI actually authenticates the checkpoint signature and path.
                root = bind_manifest(proof, manifest.read_bytes())
                for path in (from_sdk, from_cli):
                    verdict = run(cli, work, ["verify", path, "--manifest", manifest, "--pq-public-key", pin])
                    assert "Result: VALID" in verdict and "Manifest: BOUND" in verdict and root in verdict
                for kind, record in (("inclusion", "doc.txt"), ("exclusion", "absent.txt")):
                    record_proof = work / f"record-{kind}-{version}.json"
                    run(cli, work, ["prove", "--manifest", manifest, "--index", index,
                                    "--shard", "files", "--record", record, "--kind", kind,
                                    "--out", record_proof])
                    for verifier in (cli, python_cli):
                        verdict = run(verifier, work, ["verify", "--proof", record_proof,
                                                       "--manifest", manifest, "--expected-root", root])
                        assert "VALID" in verdict and root in verdict
                tampered = work / f"tampered-{version}.json"
                bad = json.loads(from_cli.read_text(encoding="utf-8"))
                leaf = bad["recordLeaf"]
                bad["recordLeaf"] = ("1" if leaf[0] == "0" else "0") + leaf[1:]
                tampered.write_text(json.dumps(bad), encoding="utf-8")
                run(cli, work, ["verify", tampered, "--manifest", manifest, "--pq-public-key", pin], reject=True)
                run(cli, work, ["verify", from_cli, "--manifest", manifest, "--pq-public-key", "00" * 64], reject=True)
                wrong = work / f"wrong-manifest-{version}.json"
                wrong.write_bytes(manifest.read_bytes() + b"\n")
                run(cli, work, ["verify", from_cli, "--manifest", wrong, "--pq-public-key", pin], reject=True)
                try:
                    bind_manifest(proof, wrong.read_bytes())
                except BindingError:
                    pass
                else:
                    raise RuntimeError("SDK binding accepted different bytes")
                evidence.append((from_cli, manifest))
                print(f"PASS v{version}: committed, both fetched, signed proof verified, "
                      "record membership/non-membership verified, tamper/wrong pin/wrong bytes rejected", flush=True)
            run(cli, work, ["verify", evidence[0][0], "--manifest", evidence[0][1], "--pq-public-key", pin])
            print("PASS: earlier evidence still verifies after later signed checkpoint", flush=True)


if __name__ == "__main__":
    main()
