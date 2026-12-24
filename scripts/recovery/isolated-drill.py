# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Real headless node recovery rehearsal using synthetic evidence only."""
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target" / "debug"
VERIFY = ROOT / "scripts" / "recovery" / "verify-record.cjs"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
API = 16377
RESTORE_API = 16378
PG = 16543


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(root.rglob("*")) if p.is_file()}


def require_unbound(port):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", port))


def request(path, *, key=None, admin=None, body=None, media="application/json"):
    headers = {"Content-Type": media}
    if key:
        headers["x-api-key"] = key
    if admin:
        headers["x-admin-key"] = admin
    try:
        with HTTP.open(urllib.request.Request(
            f"http://127.0.0.1:{API}{path}", data=body, headers=headers
        ), timeout=8) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{path} returned HTTP {exc.code}") from None


def wait_for(fn, seconds):
    started = time.monotonic()
    last_error = None
    while time.monotonic() - started < seconds:
        try:
            result = fn()
            if result:
                return result
        except (OSError, RuntimeError, TimeoutError) as exc:
            # The node is still starting; keep polling and report the last
            # error if it never comes up.
            last_error = exc
        time.sleep(3)
    detail = f" (last error: {last_error})" if last_error else ""
    raise RuntimeError("Timed out waiting for " + fn.__name__ + detail)


def boot_env(path, key, pin_path, pins_json, admin):
    env = {k: v for k, v in os.environ.items() if not (
        k.startswith(("OLYMPUS_", "PG")) or k == "DATABASE_URL"
    )}
    env.update({
        "OLYMPUS_ENV": "development",
        "OLYMPUS_DATA_DIR": str(path),
        "OLYMPUS_API_PORT": str(API),
        "OLYMPUS_PG_PORT": str(PG),
        "OLYMPUS_ADMIN_KEY": admin,
        "OLYMPUS_CHECKPOINT_PQ_KEY_FILE": str(key),
        "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS": pins_json,
        "OLYMPUS_REVOCATION_PIN_FILE": str(pin_path),
        "OLYMPUS_ANCHOR_INTERVAL_SECS": "60",
        "OLYMPUS_FEDERATION_ENABLED": "false",
        "RUST_LOG": "warn",
    })
    return env


@contextmanager
def running(path, env):
    require_unbound(API)
    require_unbound(PG)
    path.mkdir(exist_ok=True)
    log = path.parent / (path.name + ".log")
    with log.open("xb") as log_fd:
        proc = subprocess.Popen([BIN / "olympus-server"], env=env, stdout=log_fd, stderr=log_fd)
        try:
            def healthy():
                if proc.poll() is not None:
                    raise SystemExit(f"Node exited during startup ({proc.returncode}).")
                return request("/health").get("status") == "ok"
            wait_for(healthy, 140)
            yield
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                if proc.wait(timeout=60) != 0:
                    raise RuntimeError("Node did not stop cleanly")
            if (path / "olympus-pg" / "postmaster.pid").exists():
                raise RuntimeError("PostgreSQL did not stop; refusing to copy its database")
            require_unbound(PG)
            print("Node and embedded PostgreSQL stopped cleanly.", flush=True)


def ingest(name, doc, key):
    boundary = secrets.token_hex(18)
    payload = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"record_id\"\r\n\r\n{name}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"shard_id\"\r\n\r\nfiles\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fixture.txt\"\r\n"
        "Content-Type: text/plain\r\n\r\n"
    ).encode() + doc.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    value = request("/ingest/files", key=key, body=payload, media=f"multipart/form-data; boundary={boundary}")
    assert value["record_id"] == name and value["shard_id"] == "files" and not value["deduplicated"]
    return value


def record_evidence(receipt, path, doc, pin):
    value = wait_for(lambda: request("/monitor/proof/" + receipt["content_hash"]), 160)
    assert value["proofId"] == receipt["proof_id"]
    path.write_text(json.dumps(value), encoding="utf-8")
    subprocess.run(["node", VERIFY, path, pin, doc], check=True)
    checkpoint = value["checkpoint"]
    return checkpoint


def copy_cluster(src, dst):
    assert (src / "olympus-pg" / "PG_VERSION").read_text().strip() == "15"
    assert not (src / "olympus-pg" / "postmaster.pid").exists()
    dst.mkdir()
    shutil.copytree(
        src / "olympus-pg", dst / "olympus-pg",
        ignore=shutil.ignore_patterns("postmaster.pid", "postmaster.opts", "*.lock"),
    )
    shutil.copy2(src / "olympus-pg.password", dst / "olympus-pg.password")


def gpg(home, passphrase, *args):
    """Run GnuPG with a passphrase; return whether it succeeded."""
    home.mkdir(mode=0o700, exist_ok=True)
    result = subprocess.run(
        ["gpg", "--homedir", home, "--batch", "--quiet", "--no-symkey-cache",
         "--pinentry-mode", "loopback", "--passphrase-fd", "0", *args],
        input=passphrase + "\n", text=True, capture_output=True, timeout=60,
    )
    return result.returncode == 0


def escrow_signer(key, sealed, passphrase, work):
    """Encrypt the signer key, prove the copy opens only intact and with its
    passphrase, then delete the original as a lost machine would."""
    home = work / "gnupg"
    if not gpg(home, passphrase, "--symmetric", "--cipher-algo", "AES256", "--output", sealed, key):
        raise RuntimeError("Could not encrypt the signer key")
    secret = key.read_bytes()
    stored = sealed.read_bytes()
    assert not any(secret[i:i + 32] in stored for i in range(0, len(secret), 32))

    # GnuPG may leave output behind on failure, so the exit status decides.
    scratch = work / "refused-signer"
    assert not gpg(home, passphrase + "x", "--output", scratch, "--decrypt", sealed)
    scratch.unlink(missing_ok=True)
    damaged = work / "damaged.gpg"
    damaged.write_bytes(stored[:-1] + bytes([stored[-1] ^ 1]))
    assert not gpg(home, passphrase, "--output", scratch, "--decrypt", damaged)
    scratch.unlink(missing_ok=True)
    key.unlink()


def main(work):
    global API
    os.umask(0o077)
    source, backup, restored = (work / n for n in ("source", "database-backup", "restored"))
    escrow = work / "separate-escrow"
    escrow.mkdir(mode=0o700)
    admin_source = secrets.token_hex(32)
    escrow_admin = escrow / "admin"
    escrow_admin.write_text(admin_source)
    source_key = work / "live-test-signer"
    keygen = subprocess.check_output(
        [BIN / "olympus-pq-keygen", "--purpose", "checkpoint", "--out", source_key],
        text=True,
    )
    key_id = re.search(r"^key_id: ([a-f0-9]{64})$", keygen, re.M)[1]
    pin = re.search(r"^public_key: ([a-f0-9]{128})$", keygen, re.M)[1]
    pins = json.dumps({key_id: pin})
    public_pin = work / "checkpoint-public-pin"
    public_pin.write_text(pin)
    source_digest = digest(source_key)
    escrow_key = escrow / "checkpoint.key.gpg"
    passphrase = secrets.token_urlsafe(32)
    retained_pin = escrow / "revocation-epoch.pin"
    first = work / "first.txt"
    first.write_text("Synthetic recovery drill: committed before backup.\n")
    first_proof = work / "original-evidence.json"
    auth_user = {"email": "recovery-drill@example.com", "password": secrets.token_urlsafe(30),
                 "name": "Recovery Drill", "scopes": ["read", "verify", "ingest", "commit", "write"],
                 "role": "user"}
    with running(source, boot_env(source, source_key, retained_pin, pins, admin_source)):
        auth = request("/auth/admin/users", admin=admin_source, body=json.dumps(auth_user).encode())
        key = auth["api_key"]
        user = request("/auth/whoami", key=key)
        old = ingest("restore-before", first, key)
        c1 = record_evidence(old, first_proof, first, public_pin)
        assert c1["keyIdHex"] == key_id and c1["size"] == "1"
        print("Original authenticated ingest and independently pinned record proof passed.", flush=True)

    escrow_signer(source_key, escrow_key, passphrase, work)
    assert not source_key.exists()
    print("Encrypted signer backup refused a wrong passphrase and a damaged file.", flush=True)

    # At rest, keep a distinct DB image and verify all byte hashes. The
    # separate signer escrow and retained freshness pin are not in this image.
    copy_cluster(source, backup)
    expected = manifest(backup)
    (work / "backup-manifest.json").write_text(json.dumps(expected))
    copy_cluster(backup, restored)
    assert manifest(restored) == expected
    restore_key = work / "restore-signer"
    if not gpg(work / "gnupg", passphrase, "--output", restore_key, "--decrypt", escrow_key):
        raise RuntimeError("Could not decrypt the signer backup")
    assert restore_key.stat().st_mode & 0o777 == 0o600 and digest(restore_key) == source_digest
    print("Signer restored from the encrypted backup alone.", flush=True)
    if retained_pin.exists():
        print("Independently retained revocation pin will be reused.", flush=True)
    else:
        print("The synthetic ledger had no revocation pin to exercise.", flush=True)
    print(f"Restored and matched hashes for {len(expected)} files before startup.", flush=True)

    # Use a different HTTP port so the restored node cannot be confused with
    # its predecessor, and old TCP TIME_WAIT sockets cannot block startup.
    API = RESTORE_API
    with running(restored, boot_env(restored, restore_key, retained_pin, pins, escrow_admin.read_text())):
        seen = request("/auth/whoami", key=key)
        assert seen["user_id"] == user["user_id"] == auth["user_id"]
        assert seen["key_fingerprint"] == user["key_fingerprint"] and seen["role"] == user["role"]
        c1_restored = record_evidence(old, work / "restored-evidence.json", first, public_pin)
        assert c1_restored == c1
        subprocess.run(["node", VERIFY, first_proof, public_pin, first], check=True)
        print("Restored account and pre-backup evidence verified unchanged.", flush=True)

        second = work / "second.txt"
        second.write_text("Synthetic recovery drill: new write after restore.\n")
        new = ingest("restore-after", second, key)
        c2 = record_evidence(new, work / "new-evidence.json", second, public_pin)
        assert c2["size"] == "2" and c2["keyIdHex"] == key_id
        assert c2["priorRoot"] == c1["snapshotRoot"]
        record_evidence(old, work / "old-evidence-after-advance.json", first, public_pin)
        print("New evidence extended the old checkpoint under the same key; old record still verified.", flush=True)
    assert manifest(backup) == expected
    print("PASS: isolated embedded-PostgreSQL backup and restore rehearsal.", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="olympus-restore-drill-") as work:
        main(Path(work))
