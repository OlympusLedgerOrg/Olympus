# SPDX-License-Identifier: Apache-2.0
"""Opt-in Chainstack + Blockstream Bitcoin header observation exporter.

Exports the existing v1 header schema plus a SHA-256-bound provenance sidecar.
This is hosted provider agreement, not independently validated Bitcoin Core
history. Until Olympus consumes the sidecar, do not install this as a trusted
Core manifest in a running node.
"""
import argparse
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from urllib.request import (HTTPRedirectHandler, ProxyHandler, Request,
                            build_opener)
import warnings

from export_bitcoin_headers import CONFIRMATIONS, HASH, HEADER, write

CHAINSTACK_ENV = "OLYMPUS_CHAINSTACK_BITCOIN_RPC_URL"
BLOCKSTREAM = "https://blockstream.info/api"
MAX_RESPONSE = 64 * 1024
MAX_PAIR_HEADERS = 100
TIMEOUT = 20
POW_LIMIT = 0xffff << (8 * (0x1d - 3))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a path-embedded RPC credential to another URL.
        return None


def transport(request, provider):
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(
            request, timeout=TIMEOUT
        ) as response:
            if response.status != 200:
                raise ValueError()
            data = response.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                raise ValueError()
            return data.decode("utf-8")
    except Exception:
        # urllib exceptions can contain the credential-bearing URL.
        raise ValueError(f"{provider} request failed or exceeded its response limit") from None


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def parse_json(raw, provider):
    try:
        return json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, TypeError):
        raise ValueError(f"{provider} returned invalid or ambiguous JSON") from None


def chainstack(endpoint, fetch=transport):
    try:
        parts = urlsplit(endpoint)
        host = parts.hostname or ""
        allowed_host = host == "bitcoin-mainnet.core.chainstack.com" or (
            host.endswith(".p2pify.com") and host.startswith("nd-")
        )
        if (not isinstance(endpoint, str) or any(c.isspace() or ord(c) < 32 for c in endpoint)
                or parts.scheme != "https" or not allowed_host or parts.port not in (None, 443)
                or parts.username is not None or parts.password is not None or parts.query or parts.fragment
                or not re.fullmatch(r"/[A-Za-z0-9_-]+/?", parts.path or "")):
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError("Expected a key-protected Chainstack Bitcoin HTTPS RPC URL") from None

    def call(method, *params):
        data = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method,
                           "params": list(params)}).encode()
        try:
            request = Request(endpoint, data=data, headers={"Content-Type": "application/json"})
            result = parse_json(fetch(request, "Chainstack"), "Chainstack")
        except Exception:
            raise ValueError("Chainstack RPC request failed") from None
        if (not isinstance(result, dict) or type(result.get("id")) is not int
                or result["id"] != 1 or "result" not in result):
            raise ValueError("Chainstack RPC response rejected")
        # Chainstack's gateway can normalize a legacy request into an explicit
        # JSON-RPC 2.0 response. A 2.0 success has no error member, whereas a
        # legacy success must carry an explicitly null error. Never accept an
        # unversioned response with no error member or a mixed success/error.
        version = result.get("jsonrpc", "1.0")
        legacy_success = version == "1.0" and "error" in result and result["error"] is None
        v2_success = version == "2.0" and "error" not in result
        if not (legacy_success or v2_success):
            raise ValueError("Chainstack RPC response rejected")
        return result["result"]
    return call


def blockstream(fetch=transport):
    def call(path):
        try:
            return fetch(Request(BLOCKSTREAM + path), "Blockstream").strip()
        except Exception:
            raise ValueError("Blockstream request failed") from None
    return call


def valid_int(value):
    return type(value) is int and 0 <= value <= 2**32 - 1


def chain_tip(rpc):
    info = rpc("getblockchaininfo")
    if (not isinstance(info, dict) or info.get("chain") != "main"
            or info.get("initialblockdownload") is not False
            or "backgroundvalidation" in info or not valid_int(info.get("blocks"))):
        raise ValueError("Chainstack is not reporting a synced Bitcoin mainnet chain")
    return info["blocks"]


def explorer_tip(explorer):
    raw = explorer("/blocks/tip/height")
    if not re.fullmatch(r"[0-9]{1,10}", raw) or not valid_int(int(raw)):
        raise ValueError("Blockstream returned invalid tip height")
    return int(raw)


def agree_hash(rpc, explorer, height):
    cs = rpc("getblockhash", height)
    bs = explorer(f"/block-height/{height}")
    if not isinstance(cs, str) or not HASH.fullmatch(cs) or cs != bs:
        raise ValueError(f"Provider block hash disagreement at height {height}")
    return cs


def validate_header(raw, block_hash):
    if not isinstance(raw, str) or not HEADER.fullmatch(raw):
        raise ValueError("Invalid raw Bitcoin header")
    data = bytes.fromhex(raw)
    found = hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()
    if found != block_hash:
        raise ValueError("Bitcoin header hash mismatch")
    bits = int.from_bytes(data[72:76], "little")
    exponent, mantissa = bits >> 24, bits & 0x7fffff
    if bits & 0x800000 or not mantissa or exponent > 32:
        raise ValueError("Invalid Bitcoin PoW target")
    target = (mantissa >> (8 * (3 - exponent)) if exponent <= 3
              else mantissa << (8 * (exponent - 3)))
    if not 0 < target <= POW_LIMIT or int(found, 16) > target:
        raise ValueError("Bitcoin header does not meet its mainnet PoW target")
    return data


def confirmations(rpc, explorer, height, block_hash):
    cs = rpc("getblockheader", block_hash, True)
    bs = parse_json(explorer(f"/block/{block_hash}/status"), "Blockstream")
    if (not isinstance(cs, dict) or cs.get("hash") != block_hash
            or not valid_int(cs.get("height")) or cs["height"] != height
            or not valid_int(cs.get("confirmations")) or cs["confirmations"] < CONFIRMATIONS
            or not isinstance(bs, dict) or bs.get("in_best_chain") is not True
            or not valid_int(bs.get("height")) or bs["height"] != height):
        raise ValueError(f"Both providers must report a confirmed best-chain block at height {height}")
    return cs["confirmations"]


def export_pair(rpc, explorer, first, last):
    if not valid_int(first) or not valid_int(last) or not first <= last:
        raise ValueError("Invalid explicit block height range")
    if last - first + 1 > MAX_PAIR_HEADERS:
        raise ValueError(f"Provider mode is limited to {MAX_PAIR_HEADERS} headers per export")
    start_tips = [chain_tip(rpc), explorer_tip(explorer)]
    if min(start_tips) - last + 1 < CONFIRMATIONS:
        raise ValueError("Both provider tips must provide at least six confirmations")
    entries, counts = [], []
    previous = None
    for height in range(first, last + 1):
        block_hash = agree_hash(rpc, explorer, height)
        raw = rpc("getblockheader", block_hash, False)
        if raw != explorer(f"/block/{block_hash}/header"):
            raise ValueError(f"Provider raw header disagreement at height {height}")
        data = validate_header(raw, block_hash)
        if previous is not None and data[4:36][::-1].hex() != previous:
            raise ValueError("Exported headers do not form one linked chain")
        previous = block_hash
        cs_count = confirmations(rpc, explorer, height, block_hash)
        entries.append({"height": height, "header_hex": raw, "block_hash_hex": block_hash})
        counts.append({"height": height, "chainstack_confirmations_observed": cs_count})

    # Recheck both tips and the terminal best-chain height after traversing the
    # range. Each earlier header is bound to it through previous-block links.
    end_tips = [chain_tip(rpc), explorer_tip(explorer)]
    if min(end_tips) - last + 1 < CONFIRMATIONS:
        raise ValueError("A provider no longer reports six confirmations")
    if agree_hash(rpc, explorer, last) != entries[-1]["block_hash_hex"]:
        raise ValueError("Provider chain changed during export")
    final_count = confirmations(rpc, explorer, last, entries[-1]["block_hash_hex"])
    counts[-1]["chainstack_confirmations_observed"] = min(
        counts[-1]["chainstack_confirmations_observed"], final_count)
    for count in counts:
        height = count["height"]
        count["chainstack_confirmations_observed"] = min(
            count["chainstack_confirmations_observed"], start_tips[0] - height + 1,
            end_tips[0] - height + 1)
        count["blockstream_confirmations_observed"] = min(
            start_tips[1] - height + 1, end_tips[1] - height + 1)
    manifest = {"schema_version": 1, "network": "bitcoin-mainnet", "headers": entries}
    provenance = {
        "schema": "olympus-hosted-bitcoin-header-observation/v1",
        "source": "chainstack-and-blockstream",
        "independent_full_node_validation": False,
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "minimum_confirmations": CONFIRMATIONS,
        "chainstack_tip_before": start_tips[0], "blockstream_tip_before": start_tips[1],
        "chainstack_tip_after": end_tips[0], "blockstream_tip_after": end_tips[1],
        "confirmations": counts,
        "manifest_sha256": hashlib.sha256((json.dumps(manifest, indent=1) + "\n").encode()).hexdigest(),
    }
    return manifest, provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", required=True, type=int)
    parser.add_argument("--last", required=True, type=int)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    secret = os.environ.get(CHAINSTACK_ENV)
    if not secret:
        if not sys.stdin.isatty():
            raise ValueError(f"Set {CHAINSTACK_ENV} in the local process environment or use an interactive terminal")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                secret = getpass.getpass("Chainstack Bitcoin HTTPS endpoint (hidden): ")
            except (getpass.GetPassWarning, EOFError):
                raise ValueError("Could not read endpoint without echo") from None
    manifest, provenance = export_pair(chainstack(secret), blockstream(), args.first, args.last)
    # Sidecar first; a partial filesystem failure cannot masquerade as a
    # matching pair. The SHA-256 names the exact v1 bytes, not merely fields.
    sidecar = args.out.with_name(args.out.name + ".provenance.json")
    write(provenance, sidecar)
    write(manifest, args.out)
    print("Provider-pair observation exported; not independent full-node validation.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError):
        # Never display arbitrary exception content from an RPC or URL.
        # Validation errors from the exporter contain no credentials, but I/O
        # errors may contain paths; keep the command-line failure generic.
        print("Provider-pair export stopped; no provider fallback. Check configuration, agreement, confirmations and output permissions.", file=sys.stderr)
        sys.exit(1)
