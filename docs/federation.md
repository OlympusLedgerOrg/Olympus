# Federation runbook

_Audience: operators running an Olympus node that participates in a
multi-node federation over Tor hidden services._

This document covers the operational side of `src-tauri/src/federation/`.
For the protocol design, see the module-level docs in
`src-tauri/src/federation/mod.rs`. For the security audit findings that
motivated each procedure below, see
[`docs/audits/2026-05-25-zk-anchoring-federation.md`](audits/2026-05-25-zk-anchoring-federation.md).

---

## 1. Status in v0.10

Federation is **feature-gated** (`--features federation`) and **off in the
default ship** (the Tor stack isn't compiled in, so a vanilla build never
pretends to federate). To run it:

1. Build with `--features federation`:
   ```bash
   cargo tauri build --features federation
   # or, for dev:  cargo tauri dev -- --features federation
   ```
2. Persist a BJJ authority key (`OLYMPUS_BJJ_AUTHORITY_KEY`, or let bootstrap
   generate one). It no longer signs checkpoints, but the node still derives
   its bootstrap API key from it and a peer registration still carries its
   public coordinates.
3. Provision the checkpoint post-quantum key **before startup**. Wire v5
   checkpoints are signed with SLH-DSA-SHA2-256s alone and the receiver
   refuses anything else, so a node without this step cannot federate at all:
   - Write a persistent 128-byte raw FIPS 205 SHA2-256s **private** key to a
     file and set `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` to its path. The anchor cron
     loads it once at startup; if it is missing or invalid the node logs
     `checkpoint production disabled` and emits no checkpoints rather than
     signing under an ephemeral key. Keep it as carefully as the BJJ key — a
     regenerated key cannot re-sign history.
   - Incoming checkpoints are **not** trusted through an environment pin.
     Wire v5 verifies a peer's checkpoint only under the SLH-DSA key stored
     on that peer's row at registration (see
     [Registering a peer](#registering-a-peer)), and only while the peer is
     `trusted`. `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` is a separate control:
     it is read when this node verifies **its own** stored checkpoints
     (bundle export, record evidence, anchored absence, persistence
     challenge). It maps each key's ID to its 128-character lowercase public
     key, optionally with a validity window in inclusive Unix seconds (either
     bound may be left out). The ID is the lowercase hex of
     `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || pk)`, as `GET /federation/identity`
     reports it in `pq_key_id_hex`. A label that is not its key's ID is a
     configuration error, and lookup is by key ID:

     ```json
     {"<key_id_hex>": "<slh_dsa_public_key_hex>",
      "<key_id_hex_2>": {"public_key": "<hex>", "valid_from": 1765000000, "valid_until": 1796536000}}
     ```

     Only the persistence challenge reads the window (see
     [Persistence challenge](#persistence-challenge-adr-0031-4)).

     It is optional for a single node: without a matching pin, own rows
     verify under the local key loaded from the file above when its key ID
     matches.
4. Set `OLYMPUS_FEDERATION_ENABLED=1`.

On startup `main.rs` then bootstraps the Tor hidden service
(`tor::start_hidden_service`) and spawns the gossip loop (`gossip::spawn`).
The bootstrap runs off the critical path (it can take 30-60s); the new
`.onion` address is logged once it's live (`federation: hidden service live
at <addr>.onion`). Gossip push/pull is routed through the embedded Tor
client — peers are reached at their `.onion` addresses.

If `OLYMPUS_FEDERATION_ENABLED` is unset, the feature compiles but the Tor
bootstrap and gossip loop are skipped and the Tor-exposed routes report
`Federation not enabled`.

The persistence + admin surfaces (peer management, identity rotation,
gossip-error tracking) are live whenever the feature is compiled in, so
operators get a fully-instrumented federation.

### Security status — outstanding audit findings

Before enabling `OLYMPUS_FEDERATION_ENABLED=1`, operators should understand
where the federation hot path stands against the May 2026 audit (see
[`docs/audits/2026-05-25-zk-anchoring-federation.md`](audits/2026-05-25-zk-anchoring-federation.md)).
Status reflects the v0.10 tree:

| ID | Title | Status | Operator-visible impact |
|---|---|---|---|
| **H-5** | Silent wrong-circuit verifier fallback | **Addressed** | `verify::verify_checkpoint_proof` uses a single fixed verifier matched to the producer's circuit (`document_existence`) — no silent fallback chain to a circuit with a different public-signal shape. Producer (`build_own_checkpoint`) and verifier are on the same circuit, so an honest peer's checkpoint verifies. |
| **H-7** | SBT scope path must verify signature, not trust DB rows | **Addressed** | `api::middleware::auth` skips unsigned rows, checks the issuer is trusted, recomputes `commit_id`, and BJJ-EdDSA-verifies every credential before granting scopes. |
| **H-8** | Unsigned authority SBT at bootstrap | **Addressed** | `bootstrap::ensure_system_sbt` mints the bootstrap authority SBT *self-signed* (BJJ-EdDSA over the recomputed `commit_id`), populating the `issued_sig_*` / issuer-pubkey columns — no unsigned row can grant admin. |
| **H-10** | Federation admin routes need `AuthenticatedKey` + admin scope | **Addressed** | `federation::api` admin handlers (peer add/remove/trust, identity rotate) take the `AuthenticatedKey` extractor and call `require_admin` (admin scope) before any work; the Tor-exposed `tor_router` is a separate router that cannot reach the admin paths. |
| **H-11 / M-5** | Missing checkpoint existence evidence | **Addressed** | Wire v5 requires the append witness for the newest leaf. The receiver folds the signed prior root and the snapshot root from it and checks the leaf position against the signed tree size before storage. |
| **H-12 / F-3** | Equivocation default-on without operator opt-in | **Addressed** | `OLYMPUS_FEDERATION_AUTO_BLOCK` defaults to false. It applies only to equivocation proven under the pinned key (signature-verified same-size/same-timestamp conflict or broken contiguous chain); a forged push naming a peer key is rejected before classification and cannot block that peer. Set it to `1` to opt in. |
| **Checkpoint wire v5** | Incomplete signed checkpoint evidence | **Addressed** | Wire v5 carries a format-3 checkpoint (ADR-0048 step 4): one SLH-DSA-SHA2-256s signature over the BLAKE3 root statement, the append transition and the shard's parser-SMT root, with no Baby Jubjub signature. It must verify under the key pinned for the peer at registration. Wire v4 and older are refused by name. A contiguous checkpoint (one leaf past the newest accepted) must name the root accepted at the previous height as its prior root. |
| **Cryptographic peer identity** | Duplicate keys under different peer UUIDs bypass equivocation; peer deletion erases evidence | **Addressed** | A peer's checkpoint identity is its SLH-DSA key ID, unique among active peer rows (migration 0070; the BJJ identity stays unique too, migration 0051). Checkpoints persist the signer's key ID, equivocation and advisory locks key on key ID+shard, removal is a soft delete, and the evidence FK is `ON DELETE RESTRICT`. |
| **Verified replay fast path** | A replay could bypass a mandatory check | **Addressed** | The receiver verifies all v5 evidence before looking up the authenticated statement. An exact statement replay reuses the existing row and reports `replayed=true`. |

If you see a finding in the audit document that is **not** listed here, treat
it as outstanding and consult the audit's recommended order of operations
before relying on federation in production.

> **Tuning.** `OLYMPUS_FEDERATION_SYNC_INTERVAL` (seconds, floored at 10,
> default 300) sets the gossip cadence. Auto-blocking proven
> equivocators is off by default; `OLYMPUS_FEDERATION_AUTO_BLOCK=1`
> opts in (see §5).

## 2. Hidden-service identity

The HS keypair is persisted by arti in its keystore, one directory per
service nickname: `{app_data_dir}/tor/state/keystore/hss/olympus-federation/`.
(arti derives the keystore root from the state directory the desktop hands it,
so the path is `<app data dir>/tor/state/keystore`.) The `.onion` address is
deterministic across restarts as long as those key files survive.

**Back this up.** Losing the key files wipes the address and every peer
that pinned it can't reach the node until they re-add it.

| Platform | App data dir |
|---|---|
| Linux | `~/.local/share/com.olympus.olympus/tor/` |
| macOS | `~/Library/Application Support/com.olympus.olympus/tor/` |
| Windows | `%APPDATA%/com.olympus.olympus/tor/` |

Recommended backup cadence: weekly, plus once immediately after the
first successful bootstrap (when the `.onion` address is logged at
startup). A bare `tar -czf hs-keys-$(date +%F).tgz tor/` is sufficient;
restore by extracting back over the same path before starting the
desktop.

## Registering a peer

A peer is pinned by its checkpoint SLH-DSA public key. Read it from the peer's
`GET /federation/identity` (`pq_public_key_hex`, with its `pq_key_id_hex`)
through a channel you trust, then register it. Both calls below need an
`admin`-scoped API key from the `api_keys` table in the `X-API-Key` header
(for example the bootstrap key, or one minted with
`POST /admin/users/{user_id}/keys`); the `OLYMPUS_ADMIN_KEY` operator secret
is a different header (`x-admin-key`) and does not authenticate these routes.

```bash
curl -X POST -H "X-API-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
     http://127.0.0.1:$PORT/federation/peers \
     -d '{"onion_address": "<56 chars>.onion", "bjj_pubkey_x": "<decimal>",
          "bjj_pubkey_y": "<decimal>", "pq_public_key_hex": "<128 hex>"}'
```

The response carries the new peer's `id`. A registered peer is not trusted
yet, and its checkpoints are refused until you activate it:

```bash
curl -X PUT -H "X-API-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
     http://127.0.0.1:$PORT/federation/peers/<id>/trust \
     -d '{"trust_status": "trusted"}'
```

The node stores the key and its key ID. Every wire-v5 checkpoint the peer
sends must carry that key ID and verify under that key. A peer registered
before wire v5 has no key and its checkpoints are refused; there is no update
path, because ADR-0048 step 4 is a clean break and dev databases are reset.
The identity endpoint reports `null` for both fields until the node has
loaded `OLYMPUS_CHECKPOINT_PQ_KEY_FILE`.

## 3. Rotating the hidden-service identity

When you want to mint a fresh `.onion` (compromise suspected,
re-organization, hostname leak), use
**`POST /federation/identity/rotate`** (`admin` scope).

```bash
curl -X POST -H "X-API-Key: $ADMIN_API_KEY" \
     http://127.0.0.1:$PORT/federation/identity/rotate
```

Response:

```json
{
  "wiped_entries": 7,
  "next_step": "Restart the Olympus desktop process to bring up a fresh hidden service…"
}
```

`wiped_entries` counts every file and directory removed from the keystore, so
the exact number varies with how many keys the service has published. Anything
above `0` means the identity material was found and deleted.

The route only wipes the HS key material — it does **not** restart the
process, because arti caches the keypair in memory for the lifetime of
the running hidden service. After the call:

1. Stop the Olympus desktop process.
2. Restart it. The new `.onion` address is logged at startup
   (`federation: hidden service live at <new>.onion`).
3. Notify peers via your usual side channel and have them call
   `POST /federation/peers` with the new address. (Their previously
   stored entry will silently fail to reach you until updated.)

If the arti directory layout changes in a future release and the
automatic wipe stops finding the keys, the manual fallback is:

```bash
# 1. Stop the desktop process.
# 2. Locate the service's key directory (arti keeps one per nickname).
ls "$APP_DATA_DIR"/tor/state/keystore/hss/
# 3. Remove it.
rm -rf "$APP_DATA_DIR"/tor/state/keystore/hss/olympus-federation
# 4. Restart the desktop.
```

## 4. Peer health monitoring

Each gossip round, `gossip::sync_round` pulls each trusted peer's
latest checkpoint. The outcome is recorded in `peer_nodes`:

- **Success** → `last_seen_at` set to NOW(), `last_pull_error_*` cleared.
- **Failure** → `last_pull_error_at` set to NOW(),
  `last_pull_error_msg` set to a short reason (truncated at 512 chars).

A peer with `last_pull_error_at > last_seen_at` is currently failing.
Query directly:

```sql
SELECT name, onion_address,
       last_seen_at,
       last_pull_error_at,
       last_pull_error_msg
  FROM peer_nodes
 WHERE trust_status = 'trusted'
   AND (last_pull_error_at IS NOT NULL AND
        (last_seen_at IS NULL OR last_pull_error_at > last_seen_at))
 ORDER BY last_pull_error_at DESC;
```

Or via the admin API: `GET /federation/peers` returns the same fields
on every row.

## 5. Equivocation response

Auto-blocking is **opt-in, for proven equivocation only**: a
checkpoint that verified under the key pinned for the peer and either
conflicts with a stored checkpoint at the same size or timestamp, or
breaks the contiguous append chain from the accepted anchor. The
signature gate runs before classification, so a forged push naming a
peer's key is rejected and can never block that peer (audit H-12 / F-3).
Set `OLYMPUS_FEDERATION_AUTO_BLOCK=1` to opt in; manual blocking via
`PUT /federation/peers/{id}/trust` with `{"trust_status": "blocked"}`
remains available, as does manual unblocking.

Below-latest and non-contiguous arrivals are **flagged, not proven**:
without a consistency proof they cannot be bound to the accepted
anchor, but they may still be honest. They never auto-block, never
become the anchor future checkpoints must extend, and are never
co-signed. An authenticated below-anchor arrival is stored verified and
flagged so it can establish a conflict with a later signed arrival. The
accepted anchor is the newest verified, unflagged row, and the co-sign
gate already refuses flagged checkpoints. Monitor latest/list serve
this node's own checkpoints, not peer rows; peer evidence remains
visible to operators through the admin checkpoint list. A quarantined
non-contiguous row is promoted (unflagged) once the accepted anchor
catches up and its signed `prior_root` chain-binds it to that anchor
with no conflicting row. This requires the missing signed checkpoints
to arrive: current gossip pulls the latest, and the periodic producer
may never have signed an intermediate size. Recovery for that case
requires authenticated consistency proofs or production of a valid
signed intermediate history; a jump must not advance the anchor.

Equivocation events are persisted on the `peer_checkpoints` row
(`equivocation_detected = TRUE`) regardless of the auto-block setting.

## 6. Wire format

`PeerCheckpoint` carries an explicit `wire_version` (currently `5`).
The receiver checks it before parsing the rest, rejects a wire-v4 or older
envelope with a reason naming the BLAKE3 break, and rejects any other value
that doesn't match. When the wire
format changes in a future release, bump
`PEER_CHECKPOINT_WIRE_VERSION` in `federation/mod.rs` and ensure peers
upgrade in lockstep (a partial-upgrade federation will see all
cross-version pulls fail with a clear "wire_version X not supported"
error rather than silently misparsing).

### Checkpoint co-signatures (ADR-0033)

Peers can co-sign each other's checkpoints, so a checkpoint can carry M-of-N
approvals from independent operators. Set
`OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` to `M` (at least 2; the default of 1
collects nothing), or per shard with
`PATCH /admin/shards/{shard_id}/checkpoint-quorum-threshold`. Each gossip round, after pushing its newest checkpoint, the node:

1. Pins `(M, roster)` once for that checkpoint. The roster is its own
   checkpoint key plus every trusted peer's pinned key. With fewer than two
   keys, or `M` larger than the roster, nothing is pinned and the next round
   tries again.
2. Signs its own `OLY:CHECKPOINT:QUORUM:V3` approval, then asks roster peers
   (`POST /federation/checkpoint-cosign`) until `M` approvals count. A peer's
   approval counts only if it names that peer's pinned key ID and verifies.

A node approves only a checkpoint it has already received through gossip
and stored as verified from that signer, equal in every signed field, and
not flagged as equivocation. It also refuses when it is not on the roster,
or when the requester is not a trusted peer on the roster. Pins and
approvals are insert-only (`checkpoint_quorum_pins_v3`,
`checkpoint_quorum_approvals_v3`). Bundles do not export them yet.

### Persistence challenge (ADR-0031 §4)

`POST /federation/persistence-challenge` (`challenge_version` 3) answers
whether this node's signed view of a shard still holds a
`(content_hash, shard_id)` record: `proven`, `pending` with a reason,
`unproven` or `not_found`. Every answer, including a denial, is an
`OLY:PERSISTENCE:CHALLENGE:V2` SLH-DSA signature by this node's checkpoint
key over the caller's nonce and the checkpoint's own signed message
(`checkpointMessage`, recomputable from the embedded `checkpoint`). Verify it
under your own pin for `answerSignature.keyId`, not the `publicKey` the
answer carries. Without a loaded checkpoint key the route answers `503`.

`proven` needs the latest checkpoint to verify **and** its key to be pinned
in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` with a window covering the
checkpoint's timestamp. An unpinned key, including this node's own, answers
`pending` / `untrusted_attestation`.

### Consistency proof serving (Phase 3 PR-2)

`POST /federation/consistency-proof` with
`{"shard_id": "...", "prior_size": N, "size": M}` serves the proof that
this node's size-`M` checkpoint extends its size-`N` checkpoint, as
`{"prior_size": N, "nodes": [hex, ...], "digest": hex}`. `prior_root`
is deliberately absent: verify against your own pinned anchor root for
size `N` and the signed checkpoint root for size `M`, recomputing the
digest — a served proof proves nothing until it folds to roots you
already trust. Serving only: checkpoint acceptance does not require
proofs yet (that is Phase 3 PR-3, with the wire-v6 cutover).

Only checkpoint sizes are served. A negative size, `size` above `2^20`,
or `prior_size` greater than `size` answers `422` before any checkpoint
lookup. Otherwise `size` must be a stored checkpoint size for the shard
and `prior_size` must be `0` (genesis) or another stored checkpoint
size; a size that is not a stored checkpoint answers `404`. The monitor
door is `GET /monitor/checkpoints/latest?shard_id=...&anchor_size=N`,
which returns the latest checkpoint with the same envelope nested under
`consistency` (read `prior_size`, `nodes` and `digest` from there) and
an `anchoring` label; with no `anchor_size` the label is `"unanchored"`
and `consistency` is absent. Both doors share one budget: 4 KiB request
cap on the federation route, a per-origin rate bucket separate from the
shared 60/min, two concurrent generations, and a bounded proof cache.
Every request whose sizes pass the `422` checks is charged to the proof
bucket before any proof lookup; on the monitor door that is after the
latest-checkpoint read every call to that route makes, and a request
without `anchor_size` is never charged. The shared 60/min limiter
applies to every Tor request but, on the local listener, only to
requests that carry authentication material. An unauthenticated local
proof request is therefore bounded by the proof bucket alone, and its
`422` refusals and the monitor door's checkpoint read are not limited.

---

## 7. M-of-N quorum credentials

A credential can require an **M-of-N federation quorum** instead of a single
authority signature. Each of the `N` pinned signers (this node's BJJ authority
key + its trusted peers, from `peer_nodes`) signs the same domain-separated
message derived from the credential's `commit_id`; the credential is valid only
when `M` distinct signatures verify. Verification is fully offline against the
pinned signer set — no node contact, no chain.

See the dedicated doc for the design, threat model, and the optional
privacy-preserving ZK attestation:
[`docs/federation-quorum-credentials.md`](federation-quorum-credentials.md).

**Operator quick reference:**

- Build with `--features federation` (peer co-signing needs the Tor transport)
  and set `OLYMPUS_FEDERATION_QUORUM_THRESHOLD` to the default `M` (or pass
  `quorum_threshold` per request).
- Pin each co-signing node's credential key in
  `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` with `cosign_credential_types` listing
  the exact credential types it may ask this node to co-sign. The default is
  an empty, fail-closed policy; peer trust status alone never authorizes
  credential issuance. (Peer registration no longer takes this field:
  migration 0072 dropped it from `peer_nodes`.)
- Issue a quorum credential:
  ```bash
  curl -XPOST localhost:$PORT/credentials -H "x-api-key: $ADMIN" \
    -d '{"holder_key":"bjj:...","credential_type":"press_credential",
         "quorum":true,"quorum_threshold":2}'
  ```
  The issuing node signs locally, then collects co-signatures from trusted
  peers over Tor (`POST /federation/cosign`) until the threshold is met. If it
  can't reach `M`, issuance fails closed with `409 Conflict`.
- The pinned signer set and threshold are stored on the credential row; the
  per-signer signatures live in `credential_quorum_signatures`. `POST
  /credentials/{id}/verify` re-checks the quorum and reports
  `{threshold, total_signers, valid_signatures, satisfied}`.
- There is no ZK quorum proof. The `federation_quorum` circuit, which would
  have proved "≥ M of N signed" without revealing *which* peers signed, never
  had a trusted setup and was removed by ADR-0045: the node already stores every
  co-signature in `credential_quorum_signatures`, so the hiding protected
  nothing. The explicit signature set is the only quorum mechanism.

## 8. Peer demo on two machines

The peer demo connects two machines: you run a node, and a second person (the
"buddy") reaches its API over the tailnet. This is not the Tor federation
described above. It uses Tailscale for the private network and an SSH tunnel
for the API.

- **`.env.peer.example`** — the buddy's environment template. For the
  current host steps and tunnel command, use the text that
  `scripts/firewall-peer-windows.ps1` prints.
- **`scripts/firewall-peer-mac.sh`** — the buddy's macOS firewall. Run it with
  `sudo`; it limits inbound traffic to Tailscale peers and blocks Postgres.
  Add `--remove` to delete the rules.
- **`scripts/firewall-peer-windows.ps1`** — the host's Windows firewall. Run it
  as Administrator; it makes SSH (port 22) the only ingress, keeps Postgres
  closed, and prints the forwarding-only account, restricted-key, sshd
  `Match` block, host-fingerprint, tunnel and key commands for the buddy.
  Add `-Remove` to delete the rules.

The buddy authenticates as a dedicated forwarding-only account,
`olympus-buddy` — never the operator's own account. Its key carries
`restrict,port-forwarding,permitopen="127.0.0.1:8001",permitopen="localhost:8001",command="exit"`
authorized_keys options and an sshd `Match User olympus-buddy` block
(`AllowTcpForwarding local`, `PermitOpen 127.0.0.1:8001 localhost:8001`,
`PermitTTY no`, `AllowAgentForwarding no`, `X11Forwarding no`,
`ForceCommand`), so the credential cannot open a shell, PTY, agent/X11
forward, scp/sftp session, or a forward to Postgres or any other port.
Before first connect the buddy compares the presented host key's
fingerprint (`ssh-keygen -lf` on a temp file) with the fingerprint the
host shared out of band; blind `ssh-keyscan` appends to `known_hosts` are
forbidden. `scripts/check-buddy-tunnel.mjs` regression-checks that the
shipped setup keeps these restrictions.

Migration: remove the old unrestricted buddy key from the operator
account's `authorized_keys` (or `administrators_authorized_keys`), rotate
it if it was ever shared, and re-issue access only through
`olympus-buddy`.

The node binds its API to `127.0.0.1` and rejects a `Host` header that is not a
loopback name (`localhost`, `127.0.0.1` or `::1`), so give the buddy a tunnel
to a local port and use that port in the URL:

```bash
ssh -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ForwardX11=no \
  -o RequestTTY=no -N -L 18001:localhost:8001 olympus-buddy@<your-tailscale-ip>
```

These files are demo tooling, not a production deployment.
