# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Disposable two-node Tor federation rehearsal; only synthetic data and keys."""
import copy
import importlib.util
import json
import os
import re
import secrets
import signal
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "recovery_drill", Path(__file__).with_name("isolated-drill.py")
)
assert spec is not None and spec.loader is not None
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)
BIN, HTTP = recovery.BIN, recovery.HTTP
wait_for, require_unbound = recovery.wait_for, recovery.require_unbound


def canonical(value):
    # These synthetic envelopes contain ASCII strings and small integers only.
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def call(port, path, *, body=None, key=None, admin=None, method=None, expected=200):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["x-api-key"] = key
    if admin:
        headers["x-admin-key"] = admin
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=canonical(body) if body is not None else None,
        headers=headers, method=method,
    )
    try:
        with HTTP.open(req, timeout=30) as response:
            if response.status != expected:
                raise RuntimeError(f"{path}: unexpected HTTP {response.status}")
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == expected:
            return None
        raise RuntimeError(f"{path}: HTTP {exc.code}") from None


def keygen(path):
    result = subprocess.check_output(
        [BIN / "olympus-pq-keygen", "--purpose", "checkpoint", "--out", path], text=True
    )
    return (
        path,
        re.search(r"^key_id: ([a-f0-9]{64})$", result, re.M)[1],
        re.search(r"^public_key: ([a-f0-9]{128})$", result, re.M)[1],
    )


@contextmanager
def node(work, name, api, pg, signer, other, mode="evidence", interval="10"):
    path = work / name
    path.mkdir()
    admin = secrets.token_hex(32)
    require_unbound(api)
    require_unbound(pg)
    env = recovery.boot_env(
        path, signer[0], work / (name + ".pin"), json.dumps({signer[1]: signer[2]}), admin,
    )
    env.update({
        "OLYMPUS_API_PORT": str(api),
        "OLYMPUS_PG_PORT": str(pg),
        "OLYMPUS_FEDERATION_ENABLED": "1",
        "OLYMPUS_FEDERATION_SYNC_INTERVAL": interval,
        "OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD": "2",
        "OLYMPUS_CHECKPOINT_QUORUM_MODE": mode,
        "OLYMPUS_CHECKPOINT_QUORUM_WITNESSES": other[2],
        "RUST_LOG": ("info,olympus_tauri_lib::federation::gossip=debug,"
                     "olympus_tauri_lib::federation::checkpoint_cosign=debug,"
                     "olympus_tauri_lib::federation::tor=debug"),
    })
    log = work / (name + ".log")
    with log.open("xb") as file:
        proc = subprocess.Popen([BIN / "olympus-server"], env=env, stdout=file, stderr=file)
        try:
            def healthy():
                if proc.poll() is not None:
                    raise SystemExit(f"{name} exited ({proc.returncode})")
                return call(api, "/health").get("status") == "ok"
            wait_for(healthy, 180)
            def signer_ready():
                ident = call(api, "/federation/identity")
                if ident["pq_public_key_hex"] is None:
                    return None
                assert ident["pq_public_key_hex"] == signer[2] and ident["pq_key_id_hex"] == signer[1]
                return ident
            wait_for(signer_ready, 60)
            auth = call(api, "/auth/admin/users", admin=admin, body={
                "email": name + "@example.com", "password": secrets.token_urlsafe(30),
                "name": name, "scopes": ["admin", "read", "verify", "ingest", "commit", "write"],
                "role": "admin",
            }, expected=201)
            key = auth["api_key"]
            assert call(api, "/auth/whoami", key=key)["role"] == "admin"
            try:
                yield key, log
            except BaseException:
                # Report only bounded diagnostics; never print raw logs, URLs,
                # key bytes, request bodies, or credentials from either node.
                try:
                    diagnose(api, key, name, log)
                except Exception:
                    print(f"DIAGNOSTIC {name}: API snapshot unavailable", flush=True)
                raise
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    assert proc.wait(timeout=60) == 0
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
                    raise
            assert not (path / "olympus-pg" / "postmaster.pid").exists()
            require_unbound(pg)


def diagnose(port, key, name, log):
    peers = call(port, "/federation/peers", key=key)
    for item in peers:
        error = (item.get("last_pull_error_msg") or "").lower()
        kinds = [
            label for label, marker in (
                ("timeout", "timed out"),
                ("transport", "http:"),
                ("status", "peer returned"),
                ("canonical", "canonical"),
                ("signature", "signature"),
                ("body", "read body"),
            ) if marker in error
        ]
        status_code = re.search(r"peer returned ([1-5][0-9]{2})", error)
        checkpoints = call(port, f"/federation/checkpoints?peer_id={item['id']}&limit=100", key=key)
        allowed = {"quarantined_unanchored", "quarantined_pending_proof",
                   "quarantined_pending_witness", "anchored_accepted"}
        states = [(r["tree_size"], r["acceptance_status"] if r["acceptance_status"] in allowed
                   else "other") for r in checkpoints]
        print(f"DIAGNOSTIC {name}: seen={bool(item.get('last_seen_at'))} "
              f"pull_error={bool(error)} categories={kinds} "
              f"http_status={status_code[1] if status_code else None} checkpoints={states}", flush=True)
    contents = log.read_text(errors="replace")
    markers = ("gossip loop started", "gossip round failed", "skipping outbound checkpoint emission",
               "process checkpoint from", "push to ", "pull from ", "rendezvous accept failed",
               "rendezvous accept timed out", "stream accept failed", "stream accept timed out",
               "failed to connect to local port", "checkpoint quorum collection failed",
               "checkpoint co-sign from ", "checkpoint quorum threshold", "not collecting",
               "rendezvous stream request timed out", "rendezvous stream reached maximum lifetime",
               "rendezvous request stream ended", "proxy stream closed")
    counts = {m: contents.count(m) for m in markers}
    print(f"DIAGNOSTIC {name}: log event counts={counts}", flush=True)
    # Per-peer co-sign errors are intentionally caught by the gossip round.
    # Classify their bounded suffixes without printing URLs, signatures,
    # raw messages, or any other potentially sensitive log contents.
    cosign_errors = {"request_timeout": 0, "body_timeout": 0,
                     "http_rejection": 0, "transport": 0, "other": 0}
    codes = {}
    for line in contents.splitlines():
        if "checkpoint co-sign request to " not in line:
            continue
        lower = line.lower()
        match = re.search(r"peer returned ([1-5][0-9]{2})", lower)
        if "timed out reading body" in lower:
            cosign_errors["body_timeout"] += 1
        elif "request timed out" in lower:
            cosign_errors["request_timeout"] += 1
        elif match:
            cosign_errors["http_rejection"] += 1
            codes[match[1]] = codes.get(match[1], 0) + 1
        elif "http:" in lower:
            cosign_errors["transport"] += 1
        else:
            cosign_errors["other"] += 1
    print(f"DIAGNOSTIC {name}: co-sign errors={cosign_errors} statuses={codes}", flush=True)
    try:
        cp = call(port, "/federation/checkpoint/latest?shard_id=files")
        ident = call(port, "/federation/identity")
        envelope = cp.get("witness") or {}
        approvals = envelope.get("approvals") or []
        own_present = any(a.get("key_id_hex") == ident.get("pq_key_id_hex") for a in approvals)
        print(f"DIAGNOSTIC {name}: local checkpoint size={cp['tree_size']} "
              f"threshold={envelope.get('threshold')} roster_count={len(envelope.get('roster') or [])} "
              f"approval_count={len(approvals)} own_approval={own_present}", flush=True)
    except Exception:
        print(f"DIAGNOSTIC {name}: local witness envelope unavailable", flush=True)


def onion(log):
    def live():
        content = log.read_text(errors="replace")
        if "Tor bootstrap failed" in content:
            raise SystemExit("Tor bootstrap failed: network rehearsal unavailable")
        match = re.search(r"hidden service live at ([a-z2-7]{56}\.onion); starting gossip", content)
        return match[1] if match else None
    return wait_for(live, 300)


def peer(port, key, label, address, signer):
    item = call(port, "/federation/peers", key=key,
                body={"name": label, "onion_address": address, "pq_public_key_hex": signer[2]},
                expected=201)
    assert item["pq_key_id_hex"] == signer[1]
    call(port, f"/federation/peers/{item['id']}/trust", key=key,
         body={"trust_status": "trusted"}, method="PUT")
    return item["id"]


def pin(port, key, signer, cp):
    return call(port, "/federation/anchors", key=key, body={
        "signer_key_id": signer[1], "shard": "files", "size": cp["tree_size"],
        "root": cp["snapshot_root_hex"], "source": "pin",
    }, expected=201)


def anchor(port, key, signer, cp):
    row = next(a for a in call(port, "/federation/anchors", key=key)
               if a["signer_key_id_hex"] == signer[1] and a["shard_id"] == "files")
    assert row["anchor_size"] == cp["tree_size"] and row["anchor_root"] == cp["snapshot_root_hex"]


def rows(port, key, peer_id, size, status=None):
    return next((row for row in call(port, f"/federation/checkpoints?peer_id={peer_id}&limit=100", key=key)
                 if row["tree_size"] == size and (status is None or row["acceptance_status"] == status)), None)


def latest(port, size, witness=None):
    cp = call(port, "/federation/checkpoint/latest?shard_id=files")
    approvals = (cp.get("witness") or {}).get("approvals", [])
    if cp["tree_size"] == size and (witness is None or {a["key_id_hex"] for a in approvals} == witness):
        return cp
    return None


def append(work, port, key, number):
    fixture = work / f"fixture-{number}.txt"
    fixture.write_text(f"Synthetic federation fixture {number}\n", encoding="utf-8")
    recovery.API = port
    recovery.ingest(f"fed-rehearsal-{number}", fixture, key)


def main(work):
    os.umask(0o077)
    a, b = keygen(work / "a.key"), keygen(work / "b.key")
    assert a[1] != b[1]
    A, B, C, D = 16380, 16381, 16382, 16383
    # Only two concurrently running nodes with separate data, PG ports,
    # ephemeral Tor identities and freshly generated disposable signing keys.
    with node(work, "origin", A, 16550, a, b) as (ak, alog):
        with node(work, "witness", B, 16551, b, a) as (bk, blog):
            ao, bo = onion(alog), onion(blog)
            assert ao != bo
            peer(A, ak, "witness", bo, b)
            ap = peer(B, bk, "origin", ao, a)
            append(work, A, ak, 1)
            c1 = wait_for(lambda: latest(A, 1), 200)
            print("PASS: both Tor services live; independently keyed source checkpoint produced", flush=True)
            wait_for(lambda: rows(B, bk, ap, 1, "quarantined_unanchored"), 300)
            pin(B, bk, a, c1)
            wait_for(lambda: rows(B, bk, ap, 1, "anchored_accepted"), 120)
            anchor(B, bk, a, c1)
            print("PASS: real Tor checkpoint transfer and independent anchor; awaiting witness quorum", flush=True)
            c1 = wait_for(lambda: latest(A, 1, {a[1], b[1]}), 300)
            anchor(B, bk, a, c1)
            print("PASS: real Tor gossip, independent pin and two genuine witness approvals", flush=True)
            append(work, A, ak, 2)
            c2 = wait_for(lambda: latest(A, 2, {a[1], b[1]}), 300)
            append(work, A, ak, 3)
            c3 = wait_for(lambda: latest(A, 3, {a[1], b[1]}), 300)
            wait_for(lambda: rows(B, bk, ap, 3, "anchored_accepted"), 300)
            assert c3["prior_root_hex"] == c2["snapshot_root_hex"]
            anchor(B, bk, a, c3)
            proof = call(A, "/federation/consistency-proof",
                         body={"shard_id": "files", "prior_size": 1, "size": 3})
            assert proof["prior_size"] == 1 and proof["nodes"]
            print("PASS: separate witness node accepted successive signed checkpoints", flush=True)

    # Both old endpoints are now stopped. Fresh required-mode receivers
    # reuse only the disposable B signer and the independently retained c1
    # anchor. No live source can rescue intentionally incomplete envelopes.
    without = copy.deepcopy(c3)
    without.pop("consistency", None)
    without.pop("witness", None)
    with node(work, "required", C, 16552, b, a, mode="required", interval="3600") as (ck, _):
        ap = peer(C, ck, "origin", ao, a)
        pin(C, ck, a, c1)

        def push(cp, expected=200):
            return call(C, "/federation/checkpoint", body=cp, expected=expected)

        def pending(cp, status):
            out = push(cp)
            assert out["signature_verified"] and out["acceptance_status"] == status
            assert not out["auto_blocked"]
            anchor(C, ck, a, c1)

        badsig = copy.deepcopy(without)
        sig = badsig["pq_signature"]["signature_hex"]
        badsig["pq_signature"]["signature_hex"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        push(badsig, 403)
        assert rows(C, ck, ap, 3) is None
        pending(without, "quarantined_pending_proof")
        wrong = copy.deepcopy(without)
        wrong["consistency"] = copy.deepcopy(proof)
        digest = wrong["consistency"]["digest"]
        wrong["consistency"]["digest"] = ("0" if digest[0] != "0" else "1") + digest[1:]
        pending(wrong, "quarantined_pending_proof")
        proved = copy.deepcopy(without)
        proved["consistency"] = proof
        pending(proved, "quarantined_pending_witness")
        complete = copy.deepcopy(c3)
        complete["consistency"] = proof
        out = push(complete)
        assert out["signature_verified"] and out["proof_verified"]
        assert out["acceptance_status"] == "anchored_accepted"
        assert not out["equivocation_detected"] and not out["auto_blocked"]
        anchor(C, ck, a, c3)
        replay = push(complete)
        assert replay["replayed"] and replay["checkpoint_id"] == out["checkpoint_id"]
        assert next(p for p in call(C, "/federation/peers", key=ck)
                    if p["id"] == ap)["trust_status"] == "trusted"
        print("PASS: bad signature refused, missing/invalid consistency held, required witness promoted, replay idempotent", flush=True)

    with node(work, "required-witness-first", D, 16553, b, a, mode="required", interval="3600") as (dk, _):
        peer(D, dk, "origin", ao, a)
        pin(D, dk, a, c1)
        witnessed = copy.deepcopy(c3)
        witnessed.pop("consistency", None)
        out = call(D, "/federation/checkpoint", body=witnessed)
        assert out["signature_verified"] and out["acceptance_status"] == "quarantined_pending_proof"
        anchor(D, dk, a, c1)
        witnessed["consistency"] = proof
        out = call(D, "/federation/checkpoint", body=witnessed)
        assert out["signature_verified"] and out["proof_verified"]
        assert out["acceptance_status"] == "anchored_accepted"
        anchor(D, dk, a, c3)
        print("PASS: genuine witness quorum cannot replace consistency evidence", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="olympus-federation-drill-") as work:
        main(Path(work))
