#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Exercise an installed Olympus CLI outside its source checkout, without a node."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

EMPTY_BLAKE3 = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"


def smoke(binary: Path, server: bool) -> None:
    # Resolve before changing cwd. No PATH fallback to a previously installed
    # binary and no cargo invocation in the consumer directory.
    binary = binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="olympus-cli-consumer-") as workdir:
        root = Path(workdir)

        def run(*args: str, code: int = 0) -> subprocess.CompletedProcess[str]:
            result = subprocess.run(
                [str(binary), *args],
                cwd=root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
                check=False,
            )
            if result.returncode != code:
                raise AssertionError(
                    f"{args}: expected exit {code}, got {result.returncode}: "
                    f"{result.stdout}{result.stderr}"
                )
            return result

        (root / "empty.txt").write_bytes(b"")
        assert run("hash", "empty.txt").stdout.split()[:2] == [EMPTY_BLAKE3, "0"]
        assert "Olympus dataset-manifest client" in run("help").stdout
        (root / "data").mkdir()
        (root / "data" / "alpha.txt").write_bytes(b"synthetic alpha")
        run(
            "build", "--data", "data", "--dataset-id", "install-smoke",
            "--version", "1", "--shard", "files", "--out", "manifest.json",
            "--index", "index.json", "--created-at", "1700000000",
        )
        pin = json.loads((root / "manifest.json").read_text(encoding="utf-8"))[
            "manifest_root"
        ]
        # This synthetic test uses the just-built root as its known anchor;
        # actual consumers must obtain it independently from a trusted source.
        for record, label in (("alpha.txt", "INCLUSION"), ("absent.txt", "EXCLUSION")):
            run(
                "prove", "--manifest", "manifest.json", "--index", "index.json",
                "--shard", "files", "--record", record, "--out", "proof.json",
            )
            verify = ("verify", "--proof", "proof.json", "--manifest", "manifest.json")
            assert run(*verify, "--expected-root", pin).stdout.startswith(f"VALID {label}")
            assert run(*verify, code=3).stdout.startswith(f"UNANCHORED {label}")
            wrong = "0" * 64 if pin != "0" * 64 else "1" * 64
            assert "RootMismatch" in run(*verify, "--expected-root", wrong, code=1).stdout

        # Missing parameters are rejected before any network call. This
        # distinguishes the two real feature variants, unlike inspecting help.
        fetch = run("fetch", code=1)
        expected = "missing required --server" if server else "requires building with --features server"
        assert expected in fetch.stderr, fetch.stderr

    print("Installed CLI hash, inclusion/exclusion, pin rejection and feature dispatch verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--server", action="store_true")
    args = parser.parse_args()
    smoke(args.binary, args.server)
