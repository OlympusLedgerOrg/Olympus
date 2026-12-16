# SPDX-License-Identifier: Apache-2.0
"""Stage one independently selected, Bitcoin-verified checkpoint for archive CI."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, HTTPRedirectHandler, ProxyHandler, build_opener
from uuid import UUID

TARGET = "OlympusLedgerOrg/olympus-checkpoints"
MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
LIMIT = 16 * 1024 * 1024
HEX32 = re.compile(r"[0-9a-f]{64}\Z")
SLOT = re.compile(r"checkpoints/([0-9]{20})\.(json|ots|consistency\.json)\Z")
MAX_CONSISTENCY_BYTES = 8 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("node redirected; refusing to forward the API key")


def download(base, key, path, limit=LIMIT):
    req = Request(base + path, headers={"X-API-Key": key})
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("node response exceeds byte limit")
    return data


def monitor_item(raw, checkpoint_id, shard):
    # Preserve the wire bytes for the selected object, not a re-serialized dict.
    source = raw.decode("utf-8")
    decoder = json.JSONDecoder()
    # The monitor contract is a root object with shardId and checkpoints. Parse
    # root values with the decoder so a key inside string data cannot be matched.
    def skip(index):
        while index < len(source) and source[index] in " \r\n\t":
            index += 1
        return index

    if not isinstance(json.loads(source), dict):
        raise ValueError("malformed monitor response")
    pos = skip(skip(0) + 1)
    matches = []
    while source[pos] != "}":
        key, pos = decoder.raw_decode(source, pos)
        pos = skip(skip(pos) + 1)
        if key == "checkpoints":
            if source[pos] != "[":
                raise ValueError("malformed checkpoints list")
            pos = skip(pos + 1)
            while source[pos] != "]":
                start = pos
                item, pos = decoder.raw_decode(source, pos)
                if item["checkpointId"] == checkpoint_id and item["shardId"] == shard:
                    matches.append((item, source[start:pos].encode("utf-8")))
                pos = skip(pos)
                if source[pos] != ",":
                    break
                pos = skip(pos + 1)
            pos += 1
        else:
            _, pos = decoder.raw_decode(source, pos)
        pos = skip(pos)
        if source[pos] != ",":
            break
        pos = skip(pos + 1)
    if len(matches) != 1:
        raise ValueError("checkpoint is absent or ambiguous in the monitor's recent window")
    return matches[0]


def detached(digest, tree):
    if not HEX32.fullmatch(digest) or not tree or tree.startswith(MAGIC):
        raise ValueError("invalid anchor digest or expected raw OTS timestamp tree")
    return MAGIC + b"\x01\x08" + bytes.fromhex(digest) + tree


def archive_location(seq, suffix):
    if not 1 <= seq < 10**20:
        raise ValueError("invalid archive sequence")
    return f"checkpoints/{seq:020}.{suffix}"


def inspect_slots(files, seq, load, entry, proof, item, initial_prior, initial_size=None):
    pairs = {}
    for path in files:
        match = SLOT.fullmatch(path)
        if not match:
            raise ValueError(f"unexpected archive path: {path!r}")
        idx, suffix = int(match[1]), match[2]
        pairs.setdefault(idx, set()).add(suffix)
    if sorted(pairs) != list(range(1, len(pairs) + 1)) or any(
        not {"json", "ots"} <= pair for pair in pairs.values()
    ):
        raise ValueError("archive main is not contiguous")
    if seq in pairs:
        if (load(archive_location(seq, "json")), load(archive_location(seq, "ots"))) != (entry, proof):
            raise ValueError(
                "ARCHIVE CONFLICT: the existing slot contains different bytes; "
                "possible split view; compare signed statements before classifying"
            )
        return False, None
    if seq != len(pairs) + 1:
        raise ValueError("the requested slot is not the next archive sequence")
    size = int(item["size"])
    for idx in reversed(sorted(pairs)):
        old = json.loads(load(archive_location(idx, "json")))
        if old["shardId"] == item["shardId"]:
            anchor = (int(old["size"]), old["snapshotRoot"])
            break
    else:
        if initial_prior is None:
            raise ValueError("first entry for this shard requires an independently pinned prior root")
        if initial_size is None and item["priorRoot"] != initial_prior:
            raise ValueError("first nonadjacent entry also requires an independently pinned --initial-size")
        anchor = (size - 1 if initial_size is None else initial_size, initial_prior)
    prior_size, prior_root = anchor
    if prior_size < 0 or size <= prior_size or not HEX32.fullmatch(prior_root):
        raise ValueError("invalid archive predecessor or checkpoint does not extend it")
    if size == prior_size + 1:
        if item["priorRoot"] != prior_root:
            raise ValueError("archive predecessor mismatch for adjacent checkpoint")
        return True, None
    return True, anchor


def verify_gap(node, key, shard, size, anchor, verifier, signed, workdir, env):
    prior_size, prior_root = anchor
    raw = download(node, key, "/monitor/checkpoints/consistency?" + urlencode({
        "shard_id": shard, "prior_size": prior_size, "size": size
    }), limit=MAX_CONSISTENCY_BYTES)
    sidecar = Path(workdir) / "verify.consistency.json"
    sidecar.write_bytes(raw)
    checked = subprocess.run(
        [*verifier, "--anchor", f"{prior_size}:{prior_root}", "--consistency-proof", str(sidecar)],
        env=env, check=True, capture_output=True, timeout=90,
    ).stdout.decode("ascii").strip()
    if checked != signed:
        raise ValueError("consistency verifier returned a different checkpoint digest")
    return raw


def stage(args, node, key, deploy_key, authority_pin):
    shard = args.shard
    if not re.fullmatch(r"[A-Za-z0-9:._-]{1,128}", shard):
        raise ValueError("invalid shard ID")
    checkpoint_id = str(UUID(args.checkpoint_id))
    seq = args.sequence
    path = archive_location(seq, "json")
    item, entry = monitor_item(
        download(node, key, "/monitor/checkpoints?" + urlencode({"shard_id": shard, "limit": 200})),
        checkpoint_id, shard
    )
    digest, root = item["anchorHash"], item["snapshotRoot"]
    if not all(HEX32.fullmatch(x) for x in (digest, root, item["priorRoot"])):
        raise ValueError("invalid checkpoint digest or root")
    anchors = json.loads(download(node, key, "/anchors?" + urlencode({
        "checkpoint_id": checkpoint_id
    })))["anchors"]
    eligible = sorted(
        str(UUID(row["id"])) for row in anchors
        if row["checkpoint_id"] == checkpoint_id and row["anchor_kind"] == "ots"
        and row["anchored_hash"] == digest and row["verified_at"]
        and row["metadata"].get("bitcoin_attestation_verified") is True
    )
    if not eligible:
        raise ValueError("no Bitcoin-verified OpenTimestamps receipt for this checkpoint")
    proof = detached(digest, download(node, key, f"/anchors/{eligible[0]}/receipt"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.pop("OLYMPUS_CHECKPOINT_PUBLISH_READ_KEY", None)
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0",
               GIT_SSH_COMMAND=shlex.join(["ssh", "-F", os.devnull, "-i", str(deploy_key),
                                           "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                                           "-o", "StrictHostKeyChecking=yes"]))
    with tempfile.TemporaryDirectory(prefix="olympus-checkpoint-") as wd:
        def git(*args, data=None):
            return subprocess.run(["git", *args], cwd=wd, env=env, check=True, input=data,
                                  stdout=subprocess.PIPE, timeout=90).stdout

        signed = Path(wd) / "verify.json"
        signed.write_bytes(entry)
        verifier = ["olympus-verifier", "verify-monitor-checkpoint", "--entry", str(signed),
                    "--pq-public-key", authority_pin]
        verified_digest = subprocess.run(
            verifier, env=env, check=True, capture_output=True, timeout=90,
        ).stdout.decode("ascii").strip()
        if verified_digest != digest:
            raise ValueError("offline verifier digest did not match the OTS receipt")
        receipt = Path(wd) / "verify.ots"
        receipt.write_bytes(proof)
        subprocess.run(["ots", "--no-default-whitelist", "--no-cache", "verify", "-d", digest, str(receipt)], env=env, check=True, timeout=90)
        git("init", "-q")
        git("remote", "add", "origin", f"git@github.com:{TARGET}.git")
        git("fetch", "--no-tags", "origin", "refs/heads/main")
        base = git("rev-parse", "FETCH_HEAD").decode().strip()
        files = git("ls-tree", "-r", "--name-only", "-z", base, "--", "checkpoints/").decode()
        should_stage, anchor = inspect_slots(
            files.rstrip("\0").split("\0") if files else [], seq,
            lambda p: git("show", f"{base}:{p}"), entry, proof, item,
            args.initial_prior, args.initial_size,
        )
        if not should_stage:
            print("Identical checkpoint already archived.")
            return
        blobs = {path: entry, archive_location(seq, "ots"): proof}
        if anchor is not None:
            blobs[archive_location(seq, "consistency.json")] = verify_gap(
                node, key, shard, int(item["size"]), anchor, verifier, digest, wd, env,
            )
        branch = f"refs/heads/incoming/checkpoint-{seq:020}"
        if git("ls-remote", "--refs", "origin", branch):
            git("fetch", "--no-tags", "origin", branch)
            prefix = f"checkpoints/{seq:020}."
            staged = {
                p for p in git("ls-tree", "-r", "--name-only", "-z", "FETCH_HEAD",
                               "--", "checkpoints/").decode().split("\0") if p.startswith(prefix)
            }
            if staged != blobs.keys() or any(git("show", f"FETCH_HEAD:{p}") != b for p, b in blobs.items()):
                raise ValueError("ARCHIVE CONFLICT: staging slot differs; possible split view")
            print("Identical checkpoint already staged; review and merge it through archive CI.")
            return
        git("read-tree", base)
        for dest, blob in blobs.items():
            oid = git("hash-object", "-w", "--stdin", data=blob).decode().strip()
            git("update-index", "--add", "--cacheinfo", f"100644,{oid},{dest}")
        tree = git("write-tree").decode().strip()
        commit = git("-c", "user.name=Olympus checkpoint publisher", "-c",
                     "user.email=checkpoint-publisher@users.noreply.github.com",
                     "commit-tree", tree, "-p", base, "-m",
                     f"checkpoint {seq:020} {root}").decode().strip()
        # Empty lease means the branch must not exist; no ref is overwritten.
        git("push", f"--force-with-lease={branch}:", "origin", f"{commit}:{branch}")
        print(f"Staged {branch}; archive CI must pass before it reaches main.")


def main():
    target = os.environ.get("OLYMPUS_CHECKPOINT_PUBLISH_REPO")
    if not target:
        print("Checkpoint publisher disabled.")
        return
    if target != TARGET:
        raise ValueError(f"the only supported archive is {TARGET}")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", required=True)
    parser.add_argument("--checkpoint-id", required=True)
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--initial-prior")
    parser.add_argument("--initial-size", type=int,
                        help="independently pinned prior size for a first nonadjacent entry")
    args = parser.parse_args()
    if args.initial_size is not None and (args.initial_prior is None or args.initial_size < 0):
        parser.error("--initial-size must be nonnegative and used with --initial-prior")
    node = os.environ["OLYMPUS_CHECKPOINT_PUBLISH_NODE_URL"].rstrip("/")
    url = urlsplit(node)
    if (not url.hostname or url.username or url.password or url.query or url.fragment or url.path or
            not (url.scheme == "https" or
                 (url.scheme == "http" and url.hostname in {"127.0.0.1", "::1", "localhost"}))):
        raise ValueError("node URL must be an HTTPS origin or local loopback HTTP origin")
    key = os.environ["OLYMPUS_CHECKPOINT_PUBLISH_READ_KEY"]
    if not key:
        raise ValueError("a node read key is required")
    deploy_key = Path(os.environ["OLYMPUS_CHECKPOINT_PUBLISH_DEPLOY_KEY"]).resolve(strict=True)
    if not deploy_key.is_file():
        raise ValueError("deploy key must be a file")
    authority_pin = os.environ["OLYMPUS_CHECKPOINT_PUBLISH_PQ_PUBLIC_KEY"]
    if not re.fullmatch(r"[0-9a-f]{128}", authority_pin):
        raise ValueError("expected independently obtained 128-hex public key")
    stage(args, node, key, deploy_key, authority_pin)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as error:
        print(f"Checkpoint publication stopped: {error}", file=sys.stderr)
        sys.exit(1)
