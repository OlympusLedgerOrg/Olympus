# SPDX-License-Identifier: Apache-2.0
"""Export Bitcoin block headers from your own Bitcoin Core node.

Writes the trusted headers file that a node reads through
OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS and `olympus-verifier
verify-checkpoint-history` takes as --btc-headers.
Run it on the machine where Bitcoin Core runs. A pruned node works, because
pruning keeps every header.

  python3 scripts/export_bitcoin_headers.py --first 980847 --out headers.json

The file is only as trustworthy as the node it came from: anyone who takes it
from you trusts your node.

A new file is readable only by you. If Olympus runs as another user, give that
user read access once; later exports to the same file keep its permissions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HASH = re.compile(r"[0-9a-f]{64}\Z")
HEADER = re.compile(r"[0-9a-f]{160}\Z")
# The readers' limits.
MAX_HEADERS = 50_000
MAX_BYTES = 16 * 1024 * 1024
# The depth at which a Bitcoin block is conventionally treated as settled.
CONFIRMATIONS = 6


def node(command):
    """Return a function that calls the node through bitcoin-cli."""
    def call(*args):
        try:
            result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            raise ValueError(f"{command[0]} not found; pass its path with --bitcoin-cli") from None
        if result.returncode != 0:
            raise ValueError(f"bitcoin-cli {args[0]} failed: {result.stderr.strip()}")
        return result.stdout.strip()
    return call


def export(call, first, last=None):
    info = json.loads(call("getblockchaininfo"))
    if info["chain"] != "main":
        raise ValueError(f"the node follows {info['chain']!r}, not Bitcoin mainnet")
    if info["initialblockdownload"]:
        raise ValueError("the node is still in its first sync; wait until it has finished")
    if "backgroundvalidation" in info:
        raise ValueError("the node started from a snapshot and is still validating older blocks")
    newest = info["blocks"] - CONFIRMATIONS + 1
    last = newest if last is None else last
    if last > newest:
        raise ValueError(f"block {last} does not have {CONFIRMATIONS} confirmations; the newest that does is {newest}")
    if not 0 <= first <= last:
        raise ValueError(f"no blocks from {first} to {last}")
    if last - first >= MAX_HEADERS:
        raise ValueError(f"{last - first + 1} headers is over the readers' limit of {MAX_HEADERS}")

    # Walk back from the last block. Each header names the one before it, so the
    # result is one chain even if the node changes its mind meanwhile.
    tip = wanted = call("getblockhash", str(last))
    headers = []
    for height in range(last, first - 1, -1):
        raw = call("getblockheader", wanted, "false")
        if not HASH.match(wanted) or not HEADER.match(raw):
            raise ValueError(f"unexpected answer from the node for block {height}")
        data = bytes.fromhex(raw)
        found = hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()
        if found != wanted:
            raise ValueError(f"the header of block {height} hashes to {found}, not {wanted}")
        headers.append({"height": height, "header_hex": raw, "block_hash_hex": wanted})
        wanted = data[4:36][::-1].hex()
    if call("getblockhash", str(last)) != tip:
        raise ValueError("the node switched to another chain during the export; run it again")
    headers.reverse()
    return {"schema_version": 1, "network": "bitcoin-mainnet", "headers": headers}


def write(manifest, out):
    data = (json.dumps(manifest, indent=1) + "\n").encode()
    if len(data) > MAX_BYTES:
        raise ValueError(f"the file would be over the readers' limit of {MAX_BYTES} bytes")
    # Replace in one step, because a running node may read the file at any time.
    handle, scratch = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.")
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if out.exists():
            shutil.copymode(out, scratch)
        os.replace(scratch, out)
    except BaseException:
        os.unlink(scratch)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--first", type=int, required=True, help="height of the first block")
    parser.add_argument("--last", type=int,
                        help=f"height of the last block (default: the newest with {CONFIRMATIONS} confirmations)")
    parser.add_argument("--out", type=Path, required=True, help="file to write; replaced if it exists")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="path to bitcoin-cli")
    parser.add_argument("--cli-arg", action="append", default=[], metavar="ARG",
                        help="extra bitcoin-cli option, such as --cli-arg=-datadir=/data/bitcoin; repeatable")
    args = parser.parse_args()
    manifest = export(node([args.bitcoin_cli, *args.cli_arg]), args.first, args.last)
    write(manifest, args.out)
    headers = manifest["headers"]
    print(f"Wrote {len(headers)} headers, blocks {headers[0]['height']} to {headers[-1]['height']}, to {args.out}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(f"Header export stopped: {error}", file=sys.stderr)
        sys.exit(1)
