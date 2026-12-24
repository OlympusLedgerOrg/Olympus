# Federation runbook

_Audience: operators running an Olympus node that participates in a
multi-node federation over Tor hidden services._

This document covers the operational side of `src-tauri/src/federation/`.
For the protocol design, see the module-level docs in
`src-tauri/src/federation/mod.rs`. For the security audit findings that
motivated each procedure below, see
[`docs/audits/2026-05-25-zk-anchoring-federation.md`](../audits/2026-05-25-zk-anchoring-federation.md).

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
2. Provision the checkpoint post-quantum key **before startup**. Wire v6
   checkpoints are signed with SLH-DSA-SHA2-256s alone and the receiver
   refuses anything else, so a node without this step cannot federate at all:
   - Write a persistent 128-byte raw FIPS 205 SHA2-256s **private** key to a
     file and set `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` to its path. The anchor cron
     loads it once at startup; if it is missing or invalid the node logs
     `checkpoint production disabled` and emits no checkpoints rather than
     signing under an ephemeral key. Keep it like a root key — a
     regenerated key cannot re-sign history.
   - Incoming checkpoints are **not** trusted through an environment pin.
     Wire v6 verifies a peer's checkpoint only under the SLH-DSA key stored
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
3. Set `OLYMPUS_FEDERATION_ENABLED=1`.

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
[`docs/audits/2026-05-25-zk-anchoring-federation.md`](../audits/2026-05-25-zk-anchoring-federation.md)).
Status reflects the v0.10 tree:

| ID | Title | Status | Operator-visible impact |
|---|---|---|---|
| **H-5** | Silent wrong-circuit verifier fallback | **Addressed** | `verify::verify_checkpoint_proof` uses a single fixed verifier matched to the producer's circuit (`document_existence`) — no silent fallback chain to a circuit with a different public-signal shape. Producer (`build_own_checkpoint`) and verifier are on the same circuit, so an honest peer's checkpoint verifies. |
| **H-7** | SBT scope path must verify signature, not trust DB rows | **Addressed** | `api::middleware::auth` skips unsigned rows, resolves the issuer from trust pins (never the row), recomputes `commit_id`, and SLH-DSA-verifies every credential (ADR-0048 step 3) before granting scopes. |
| **H-8** | Unsigned authority SBT at bootstrap | **Addressed** | `bootstrap::ensure_system_sbt` mints the bootstrap authority SBT *self-signed* with the credential SLH-DSA key over the recomputed `commit_id` — no unsigned row can grant admin. |
| **H-10** | Federation admin routes need `AuthenticatedKey` + admin scope | **Addressed** | `federation::api` admin handlers (peer add/remove/trust, identity rotate) take the `AuthenticatedKey` extractor and call `require_admin` (admin scope) before any work; the Tor-exposed `tor_router` is a separate router that cannot reach the admin paths. |
| **H-11 / M-5** | Missing checkpoint existence evidence | **Addressed** | Wire v7 requires the append witness for the newest leaf. The receiver folds the signed prior root and the snapshot root from it and checks the leaf position against the signed tree size before storage. |
| **H-12 / F-3** | Equivocation auto-block weaponisation | **Addressed** | `OLYMPUS_FEDERATION_AUTO_BLOCK` is default-on for proven equivocation only (decision D3, flipped in Phase 3 PR-3): signature-verified same-size/same-timestamp conflict, or a signed root conflicting with the pinned anchor at its size. The signature gate runs before classification, so a forged push naming a peer key is rejected and cannot block that peer, and a bad or missing consistency proof quarantines instead of blocking. Set it to `0` to opt out. |
| **Checkpoint wire v6** | Fork splice / unanchored acceptance | **Addressed** | Wire v6 carries a format-3 checkpoint (ADR-0048 step 4) plus an optional consistency-proof envelope. It must verify under the key pinned for the peer at registration, and it is `anchored_accepted` only if it extends the operator's pinned anchor under a verifying consistency proof (or the contiguous append witness). Everything else quarantines labelled or is proven equivocation; only anchored rows anchor, cosign, or serve as latest. Wire v5 and older are refused by name (hard cutover, decision D4). Wire v7 (ADR-0051) keeps these rules, adds the witness envelope, and is itself a hard cutover: v6 is now refused by name too. |
| **Cryptographic peer identity** | Duplicate keys under different peer UUIDs bypass equivocation; peer deletion erases evidence | **Addressed** | A peer's checkpoint identity is its SLH-DSA key ID, unique among active peer rows (migration 0070), and an active peer must carry one (migration 0081, which also dropped the retired Baby Jubjub peer identity). Checkpoints persist the signer's key ID, equivocation and advisory locks key on key ID+shard, removal is a soft delete, and the evidence FK is `ON DELETE RESTRICT`. |
| **Verified replay fast path** | A replay could bypass a mandatory check | **Addressed** | The receiver verifies all v6 evidence before looking up the authenticated statement. An exact statement replay reuses the existing row and reports `replayed=true`. |

If you see a finding in the audit document that is **not** listed here, treat
it as outstanding and consult the audit's recommended order of operations
before relying on federation in production.

> **Tuning.** `OLYMPUS_FEDERATION_SYNC_INTERVAL` (seconds, floored at 10,
> default 300) sets the gossip cadence. Auto-blocking proven
> equivocators is on by default; `OLYMPUS_FEDERATION_AUTO_BLOCK=0`
> opts out (see §5).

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
     -d '{"onion_address": "<56 chars>.onion", "pq_public_key_hex": "<128 hex>"}'
```

The response carries the new peer's `id`. A registered peer is not trusted
yet, and its checkpoints are refused until you activate it:

```bash
curl -X PUT -H "X-API-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
     http://127.0.0.1:$PORT/federation/peers/<id>/trust \
     -d '{"trust_status": "trusted"}'
```

The node stores the key and its key ID. Every wire-v6 checkpoint the peer
sends must carry that key ID and verify under that key. A peer registered
before the SLH-DSA key pin existed has no key: migration 0081 retired every
such peer, and there is no update path, because ADR-0048 is a clean break and
dev databases are reset. Register it again with its key. The request refuses
the retired `bjj_pubkey_x`/`bjj_pubkey_y` fields by name.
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

## 5. Acceptance and equivocation response

A signature-verified checkpoint is **anchored only against a pin**.
Pin an anchor per `(signer key ID, shard)` with the pins file
(`OLYMPUS_CHECKPOINT_ANCHOR_PINS_FILE`, JSON, fail-closed at startup)
or `POST /federation/anchors` (admin; `pin`, `tofu`, or `genesis`
source). Registering a peer does not anchor it. The pins file only
sets an anchor where none is stored: it is re-read at every start, and
a stored anchor that has advanced or been re-pinned is kept (a
disagreeing pin is logged). Moving a stored anchor, backwards
included, is an admin API re-pin, which returns rows accepted beyond
the new anchor to `quarantined_unanchored` before promotion re-runs.
Acceptance states:

- `anchored_accepted` — extends the pinned anchor under a verifying
  consistency proof, or is the contiguous append (`prior_root` equal
  to the anchor root). The anchor advances; only these rows anchor,
  cosign, or serve as latest.
- `quarantined_unanchored` — no anchor pinned yet (TOFU candidate).
- `quarantined_pending_proof` — ahead of the anchor without a
  verifying proof. Push announces, pull anchors: the pull path
  fetches the proof for its own anchor from
  `POST /federation/consistency-proof` and re-presents the checkpoint;
  a re-push carrying the proof promotes in place. Withholding a proof
  is delay, not rejection, and never equivocation.
- `quarantined_pending_witness` — consistency-anchored past the pin,
  but required mode (below) is holding it for an anchored-satisfied
  witness quorum. Does not anchor, cosign or serve as latest;
  promotion on re-push, pull or gossip retry re-checks consistency,
  conflict, anchor freeze and witness satisfaction under the lock.
  Invalid or withheld approvals are delay, never equivocation.
- `quarantined_suspicious` — below the anchor without a historical
  match. Flagged, never anchors, never co-signed.
- `historical_verified` — below the anchor and matching anchored
  history (or genesis). Never moves the anchor backwards.
- `proven_equivocation` — a signed same-size/same-timestamp conflict,
  or a signed root differing from the anchor at the anchor size. Both
  signed statements are flagged and demoted. If the anchor checkpoint
  itself is implicated, the anchor freezes (no promotion, no
  cosigning) until an explicit operator re-pin.

Promotion is a loop under the per-(signer, shard) advisory lock:
pinning an anchor, or advancing it, promotes the honest quarantined
backlog in size order. Gossip is per (signer, shard) throughout
(Phase 3 PR-4): own checkpoints are announced newest-per-shard,
pulls fetch each tracked shard's latest (`GET
/federation/checkpoint/latest?shard_id=...`), and
`quarantined_pending_proof` and `quarantined_pending_witness` rows are retried on the gossip cadence (proof fetch, and re-pull of the shard's latest witness envelope respectively)
with exponential backoff per (signer, shard) — signer first, then
other trusted peers, under per-round and per-peer fetch caps. A
proof that cannot be fetched, or does not fold from the anchor,
leaves the row quarantined and visible; it never expires into
acceptance and is never equivocation. On promotion the peer
checkpoint's frontier is derived from the verifying proof (or
extended from the anchored row's frontier on a contiguous append),
fold-verified against the signed root, and persisted with the
checkpoint. Equivocation-evidence gossip is not part of this
(decision D7); split-view detection remains later work. Existing pre-v6 rows are
`quarantined_unanchored`; re-anchoring surfaces any forked branch in
the backlog as quarantined/proven rather than silently anchoring it —
expect that moment on upgrade and investigate before re-pinning.

Auto-blocking is **default-on, for proven equivocation only**
(decision D3). The signature gate runs before classification, so a
forged push naming a peer's key is rejected and can never block that
peer (audit H-12 / F-3), and a bad proof quarantines instead of
blocking. Set `OLYMPUS_FEDERATION_AUTO_BLOCK=0` to opt out; manual
blocking via `PUT /federation/peers/{id}/trust` with
`{"trust_status": "blocked"}` remains available, as does manual
unblocking. Equivocation events are persisted on the
`peer_checkpoints` row (`equivocation_detected = TRUE`,
`acceptance_status = 'proven_equivocation'`) regardless of the
auto-block setting. Acceptance orders by tree size against the
anchor; `signed_at` is claimed time and never orders acceptance.

### Upgrading to wire v7 (migration runbook)

Wire v7 (checkpoint-quorum PR-5, ADR-0051) is a hard cutover like v6:
mixed fleets partition until upgraded, v6 envelopes are refused by name
with a reason naming witness approvals and required mode, and there is
no dual-accept window. Approvals-on-wire is the change; acceptance
semantics are unchanged for off/evidence mode. Sequence:

1. **Deploy** the wire-v7 build to every peer as close together as
   operations allow. Cross-version pulls fail with a clear
   `wire_version` error rather than misparsing.
2. **Stay in evidence mode first.** With `M >= 2` configured, confirm
   approvals are actually collected and stored, monitor witness labels
   show counted approvals reaching threshold, and bundle v8 exports
   verify as `VALID_WITNESSED` against your witness pin.
3. **Only then consider required mode**, per shard, with
   operator-listed witnesses. An all-required federation cannot
   bootstrap a quorum from nothing — a node cosigns only checkpoints
   it has itself anchored — so witnesses must anchor in evidence/off
   mode before required receivers can promote. Required mode prefers
   stall over unwitnessed advance: watch `pending_witness_checkpoints`
   in `GET /federation/status` after enabling it.
4. **Bundles need no re-issue.** v8 is emitted; v7 bundles verify
   witness-absent and v6 as UNANCHORED, never VALID.

### Upgrading to wire v6 (historical runbook)

Wire v6 is a hard cutover (decision D4): mixed fleets partition until
upgraded, and there is no dual-accept window, because a window is a
downgrade path. Sequence the upgrade deliberately:

1. **Deploy** the wire-v6 build to every peer in the federation as
   close together as operations allow. Cross-version pulls fail with a
   clear `wire_version` error rather than misparsing; that partition is
   the accepted cost, stated here so it is not mistaken for an outage
   bug.
2. **Read the frontier backfill report.** Own checkpoints gain a
   persisted frontier cover (fold-checked); a backfill failure is
   reported loudly and that checkpoint cannot serve proofs until it is
   resolved. Do not paper over it by re-signing history.
3. **Pin anchors** per `(signer key ID, shard)` — the pins file
   (`OLYMPUS_CHECKPOINT_ANCHOR_PINS_FILE`, JSON, fail-closed at
   startup: malformed config is fatal before the database is touched)
   or `POST /federation/anchors`. Pin a checkpoint you have
   independent reason to trust, or genesis. Registering a peer does
   not anchor it, and absent pins everything stays
   `quarantined_unanchored`: fail-closed, but operationally loud.
   TOFU is an explicit, labelled operator confirmation through the
   admin API or pins file only — never automatic, and never a desktop
   click-through in this phase.
4. **Watch promotion.** Pinning or advancing an anchor promotes the
   honest quarantined backlog in size order, fetching proofs where
   needed. Existing pre-v6 peer rows all start
   `quarantined_unanchored`; re-anchoring is the moment a forked
   branch in the backlog, if one exists, becomes visible as
   quarantined or proven equivocation instead of silently anchoring.
   Expect that moment and investigate before re-pinning — do not
   re-pin past an unexplained backlog to make it go away.
5. **Confirm no unexplained quarantine remains.** Rows stuck in
   `quarantined_pending_proof` mean a proof could not be fetched or
   did not fold from your anchor; gossip retries with backoff, and a
   withheld proof is delay, not equivocation. A frozen anchor means
   proven equivocation implicated the anchor checkpoint itself:
   promotion and cosigning stop until you explicitly re-pin after
   investigating which signed statement you trust.
6. **Bundles need no re-issue.** v7 is emitted (anchored only when an
   anchor is supplied at export; otherwise labelled unanchored and
   never VALID-labelled); legacy v6 bundles verify as UNANCHORED
   (exit 3), never VALID. Anchored re-export is an admin action.

Recovery is re-pinning, and it is always an operator decision with an
audit trail (`checkpoint_anchor_events`), never an automatic fallback
to a newer or larger checkpoint. `signed_at` is claimed time and
never orders acceptance; if a key is compromised, remove its pin —
historical verification against a retained closed-window pin is
labelled claimed-time, never plain VALID.

## 6. Wire format

`PeerCheckpoint` carries an explicit `wire_version` (currently `7`).
The receiver checks it before parsing the rest, rejects a wire-v6
envelope with a reason naming witness approvals and required mode, a
wire-v5 envelope with a reason naming consistency-proof acceptance, a
wire-v4 or older envelope with a reason naming the BLAKE3 break, and
any other value that doesn't match. The envelope carries optional
`consistency` (`{prior_size, nodes, digest}` — `prior_root` is
deliberately absent, because the receiver's pin supplies it) and
optional `witness` (`{threshold, roster, approvals}`, roster members
as `{key_id_hex, public_key_hex}`) objects. Push and pull-latest body
caps are 1.25 MiB, sized for a full 16-approval quorum; other
federation caps are unchanged. When the wire
format changes in a future release, bump
`PEER_CHECKPOINT_WIRE_VERSION` in `federation/mod.rs` and ensure peers
upgrade in lockstep (a partial-upgrade federation will see all
cross-version pulls fail with a clear "wire_version X not supported"
error rather than silently misparsing).

### Checkpoint co-signatures (ADR-0051; ADR-0033 historical)

Peers can co-sign each other's checkpoints, so a checkpoint can carry M-of-N
approvals from independent operators. Set
`OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` to `M` (at least 2; the default of 1
collects nothing), or per shard with
`PATCH /admin/shards/{shard_id}/checkpoint-quorum-threshold`. Each gossip round, after pushing its newest checkpoint, the node:

1. Pins `(M, roster)` once for that checkpoint. When
   `OLYMPUS_CHECKPOINT_QUORUM_WITNESSES` lists witnesses, the roster is
   the listed keys that belong to trusted peers with a pinned checkpoint
   key, plus its own checkpoint key. A listed witness that is not yet a
   trusted peer with that key pinned is left out, and because the pin is
   permanent it stays out for that checkpoint; a later checkpoint includes
   it once it is registered. So register and trust every listed witness
   before enabling collection. Without a witness list, the roster is its
   own key plus trusted peers' pinned keys. Either way it is capped at 16 distinct
   members (`2 <= M <= N <= 16`), and a larger set pins a deterministic
   witness subset including this node. With fewer than two keys, or `M`
   larger than the roster, nothing is pinned and the next round tries again.
   A legacy pin over the cap is retained as evidence and never truncated,
   but nothing collects under it.
2. Signs its own `OLY:CHECKPOINT:QUORUM:V3` approval, then asks roster peers
   (`POST /federation/checkpoint-cosign`) until `M` approvals count. A peer's
   approval counts only if it names that peer's pinned key ID and verifies.

A node approves only a checkpoint it has already received through gossip
and stored as `anchored_accepted` from that signer, equal in every signed
field, and not flagged as equivocation. Counting gives each roster member
one attempt, attempts the origin first, then trusted witnesses, stops at
`M`, and refuses more approvals than roster members before any signature
is checked. Counting is not acceptance: the anchored verifiers require an
explicit non-empty trusted-witness set, the origin on the roster with a
counted approval, and a counted non-origin trusted witness — offline the
roster must be a subset of `trusted ∪ {origin}` (a grafted roster counts
but never anchors), in federation it must exactly match the pin. The bare
count is named `count_*_unanchored` and is collection bookkeeping only.
Configuring `M >= 2` is **evidence mode** by default (checkpoint-quorum
PR-4, decision Q2): approvals are collected, stored, exported and
labelled, but acceptance does not wait for them — an anchored
checkpoint without quorum is anchored, labelled witness-unsatisfied,
and only anchored plus witness-satisfied earns `VALID_WITNESSED` in
bundle verification. A threshold of 1 is `off`, named as disable. The
mode is explicit with `OLYMPUS_CHECKPOINT_QUORUM_MODE`
(`off`/`evidence`/`required`), overridable per shard with
`PATCH /admin/shards/{shard_id}/checkpoint-quorum-mode`, whose
optional `threshold` field (omitted keeps the stored override, `null`
clears it, a number sets it) changes mode and threshold together in one
validated update, so a shard can move between `off` (1) and an `M >= 2`
mode without passing through an invalid pair; an invalid
mode/threshold/witness combination fails startup in every binary and
is refused by the admin endpoints. **Required mode** (PR-5, opt-in)
makes acceptance wait: a consistency-anchored checkpoint whose carried
witness envelope is not anchored-satisfied against the operator-listed
witnesses (`OLYMPUS_CHECKPOINT_QUORUM_WITNESSES`, comma-separated
128-hex public keys, plus the local key; blocked or removed witnesses
do not count) quarantines as `quarantined_pending_witness`. The
envelope threshold must be at least the configured threshold, the
origin must be on the roster with a counted approval, at least one
counted non-origin approval must be trusted, and the roster must be a
subset of trusted-plus-origin (exactly the pin, where a pin exists).
Witness anchoring never substitutes for consistency anchoring: a
satisfied quorum over an unanchored checkpoint is still UNANCHORED.
Required mode prefers stall over unwitnessed advance: witness downtime
holds the shard's anchored tip, visible in `GET /federation/status`
(`pending_witness_checkpoints`), the checkpoint list and monitor
`pending_witness` labels. Note the liveness interaction: a node only
cosigns checkpoints it has itself anchored, so an all-required
federation cannot bootstrap a quorum from nothing — witnesses must be
able to anchor (evidence/off) or approvals must already exist before
required receivers can promote. It also refuses when it is not on the roster,
or when the requester is not a trusted peer on the roster.

The responder signs only parameters it also trusts (checkpoint-quorum
PR-3): every roster member must be a locally trusted peer's pinned
checkpoint key or this node — an unknown member is refused by key ID
(`unknown_roster_member`), so a requester cannot pad the roster with
Sybil keys — and `M` must not be below this node's configured threshold
for the shard (`threshold_below_local_minimum`), so a requester cannot
lower the threshold this node endorses. Duplicate members are refused,
a frozen anchor stops cosigning until an operator re-pins
(`anchor_frozen`), and signing runs under a per-requester rate budget
(20/min) and a shared two-permit signing semaphore with a 10-second
queue (`503` when full), because signing is the expensive direction.
Requests are not authenticated, so anyone who holds an origin's
checkpoint can send it again. A repeated request is therefore answered
with the approval already made and spends none of that origin's budget,
and requests for a checkpoint the origin has since replaced draw on a
separate budget.
Refusals carry a stable `reason` code beside `error` and are logged
with the roster hash; a refusal never yields a partial signature.
What co-signing endorses is then well-defined: this checkpoint, under
this roster the responder also trusts, at at least this threshold. Pins and
approvals are insert-only (`checkpoint_quorum_pins_v3`,
`checkpoint_quorum_approvals_v3`).

Evidence surfaces (PR-4): bundle export is schema v8 and carries a
`witness` block — threshold, roster, stored approvals and the producer's
`witness_status` against its locally trusted witness set (`null` when
quorum is off; a legacy oversized pin exports as
`legacy_oversized_roster`, evidence only, never satisfiable). The
JS/Rust/Python bundle verifiers check it against the caller's own
`--witness-pin` file; `--require-witness` makes an unsatisfied witness
exit 3 (`WITNESS_UNSATISFIED`) instead of plain VALID. Monitor
latest/list/MMD rows carry a stored-evidence `witness` label
(`witnessStatus`, counted stored approvals, threshold, roster pin
identity) and assert no satisfaction — the caller verifies from the
bundle. Approvals travel on the federation wire from PR-5: the
producer attaches its stored pin and approvals as the wire-v7
`witness` envelope on gossip push and pull-latest (never in off mode,
never a legacy-oversized pin). Wire v6 was a closed shape
(`deny_unknown_fields`) whose 1 MiB caps a full quorum exceeds, so per
decision Q3 approvals-on-wire is the wire-v7 hard cutover, not an
additive v6 field; mixed fleets partition until upgraded, as with v6.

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
`pending` / `untrusted_attestation`. Once this node has accepted an ADR-0041
trust list, the pins no longer count here: the Active list must grant the key
`checkpoint_authority` at the checkpoint's timestamp.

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

Only checkpoint sizes are served. A negative size, `size` above `2^32`,
or `prior_size` greater than `size` answers `422` before any checkpoint
lookup. Otherwise `size` must be a stored, verified checkpoint size for the shard
and `prior_size` must be `0` (genesis) or another stored, verified checkpoint size; a size that is not a stored checkpoint answers `404`. The monitor
door is `GET /monitor/checkpoints/latest?shard_id=...&anchor_size=N`,
which returns the latest checkpoint with the same envelope nested under
`consistency` (read `prior_size`, `nodes` and `digest` from there) and
an `anchoring` label; with no `anchor_size` the label is `"unanchored"`
and `consistency` is absent. To request the envelope for an exact target,
including a historical checkpoint, use
`GET /monitor/checkpoints/consistency?shard_id=...&prior_size=N&size=M`.
Monitor checkpoint serving is verified-only (Phase 3 PR-6): latest,
list, MMD and the membership proofs skip and log malformed or
unverifiable checkpoint rows (a planted huge-`tree_size` row cannot
shadow the signed checkpoint), and every served row or proof carries
its `anchoring` label in the body (`"unanchored"`, or
`"consistency-proof"` when an `anchor_size` is supplied; never
`"anchored"`, which only your pin can establish). Membership
responses also name `proofKind` (`existence` / `non_existence`) and
`checkpointTreeSize`; a non-existence proof on the membership door is
never reported valid. All proof-serving routes share one budget: 4 KiB request
cap on the federation route, a per-origin rate bucket separate from the
shared 60/min, two concurrent generations, and a bounded proof cache.
Every request whose sizes pass the `422` checks is charged to the proof
bucket before any proof lookup. For `/monitor/checkpoints/latest`, that is
after the latest-checkpoint read, and a request without `anchor_size`
is never charged. The exact-size `/monitor/checkpoints/consistency` route
charges every request that passes its size checks. The shared 60/min limiter
applies to every Tor request but, on the local listener, only to
requests that carry authentication material. An unauthenticated local
proof request is therefore bounded by the proof bucket alone, and its
`422` refusals and the latest route's checkpoint read are not limited.

Publisher rollback: unset `OLYMPUS_CHECKPOINT_PUBLISH_REPO` to pause staging.
Once a `.consistency.json` sidecar is on archive `main`, do not resume with
a publisher that predates sidecar support: it rejects the path when scanning
archive history. Keep archived proofs untouched and resume only with a
sidecar-aware publisher.

---

## 7. M-of-N quorum credentials

A credential can require an **M-of-N federation quorum** instead of a single
issuer signature. The roster is every SLH-DSA credential key holding
`federation_authority` (this node's key plus its pins in
`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`). Each member signs the same
`OLY:SBT:QUORUM:V3` message, which binds the credential's `commit_id`, `M`
and the sorted roster; the credential is valid only when `M` distinct members'
approvals verify and one of them is a key trusted to issue. Verification is
fully offline against the pinned roster and the caller's trusted issuer keys,
with no node contact and no chain.

See the dedicated doc for the design and threat model:
[`docs/reference/federation-quorum-credentials.md`](../reference/federation-quorum-credentials.md).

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
    -d '{"holder_key":"user:...","credential_type":"press_credential",
         "quorum":true,"quorum_threshold":2}'
  ```
  The issuing node signs locally, then collects approvals from trusted
  peers over Tor (`POST /federation/cosign`) until the threshold is met. If it
  can't reach `M`, issuance fails closed with `409 Conflict`. The responder
  applies the same policy shape as checkpoint cosign: every roster member
  must be a federation-authority pin in
  `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` or the responder itself (unknown
  members refused by key ID, roster capped at 10 before any key is
  decoded), `M` must not be below the responder's
  `OLYMPUS_FEDERATION_QUORUM_THRESHOLD`, and signing shares the
  per-requester rate budget and signing semaphore. A repeated request is
  answered with the approval already made and spends no budget. Refusals carry a
  stable `reason` code.
- The roster, threshold and approvals are stored on the credential row
  (`quorum_pq_roster`, `quorum_threshold`, `quorum_pq_approvals`). `POST
  /credentials/{id}/verify` re-checks the quorum and reports
  `{threshold, roster_size, valid_approvals, satisfied, issuer_anchored,
  rejection}`.
- There is no ZK quorum proof. The `federation_quorum` circuit, which would
  have proved "≥ M of N signed" without revealing *which* peers signed, never
  had a trusted setup and was removed by ADR-0045: the node stores every
  approval in clear on the row, so the hiding protected nothing. The explicit
  approval set is the only quorum mechanism.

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

## Reconcile pending SMT flags

Use `POST /federation/smt-reconcile/v2` on the local admin listener for
scoped or resumed reconciliation. Sign the exact **v2 path** and a
canonical JSON object containing optional `shard_id` and the paired
`after_ts` / `after_proof_id` cursor fields. Both role and admin scope
are required; the existing signed-admin envelope is mandatory in
production and preview. The inner payload is limited to 4 KiB.

For a capped walk (`more: true`), use the returned `nextAfter.ts` and
`nextAfter.proofId` as the next signed cursor, keeping the intended shard
filter. Do not fall back to the legacy endpoint after a 404 or any
other rejection: an older node may silently ignore an unversioned
signed-body filter and reconcile outside the requested shard.

The legacy `POST /federation/smt-reconcile` remains available for
unsigned development query parameters and unscoped signed calls with
`{}`. New versions refuse nonempty JSON parameters on that path.
Neither endpoint is on the public Tor router.
