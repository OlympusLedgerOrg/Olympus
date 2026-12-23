# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Explicit setup only. Fetch data-only pinned model assets, never documents."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import struct
import urllib.request

from worker import ASSETS, MODEL_REPO, MODEL_REVISION, verify_asset

def setup(home, wheel_dir=None):
    home.mkdir(parents=True, exist_ok=True)
    model = home / "model"
    model.mkdir(exist_ok=True)
    for name, size, digest in ASSETS:
        path = model / Path(name).name
        if not path.exists():
            url = f"https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_REVISION}/{name}"
            partial = path.with_suffix(path.suffix + ".download")
            with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as f:
                data = response.read(size + 1)
                f.write(data)
            verify_asset(partial, size, digest)
            partial.replace(path)
        verify_asset(path, size, digest)
    venv = home / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    python = venv / "Scripts" / "python.exe"
    # Only prebuilt packages in an isolated venv; no global installs.
    lock = Path(__file__).with_name("requirements-win-py312.txt")
    args = [str(python), "-m", "pip", "install", "--only-binary=:all:",
            "--require-hashes", "--no-deps", "--no-input", "--disable-pip-version-check", "--force-reinstall"]
    if wheel_dir is not None:
        args.extend(["--no-index", "--find-links", str(wheel_dir)])
    subprocess.run([*args, "-r", str(lock)], check=True)
    subprocess.run([str(python), "-m", "pip", "check"], check=True)
    shutil.copyfile(Path(__file__).with_name("worker.py"), home / "worker.py")


def main():
    if os.name != "nt" or sys.version_info[:2] != (3, 12) or struct.calcsize("P") != 8:
        raise SystemExit("Local AI setup supports 64-bit Windows with Python 3.12 only.")
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", type=Path, default=Path(os.environ["LOCALAPPDATA"]) / "OlympusLocalAI")
    parser.add_argument('--wheel-dir', type=Path, help='Optional local wheel cache; hashes still required')
    args = parser.parse_args()
    home = args.home.resolve()
    setup(home, args.wheel_dir)
    print(f"Ready. Set OLYMPUS_LOCAL_AI_HOME={home} before launching Olympus.")
    print("No background service or system setting was changed.")


if __name__ == "__main__":
    main()
