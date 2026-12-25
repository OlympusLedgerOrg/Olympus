# AGENTS.md

`AGENTS.md` is the only agent-instructions document here; `CLAUDE.md` and
`.github/copilot-instructions.md` point to it, and `context.json` holds
machine-readable facts, not guidance — put new instructions here, never in a
second copy.

Current version: **v0.10.0** (June 2026).

## Absolute Upstream Boundary

This is a permanent, non-negotiable owner policy.

- Never submit, open, update, comment on, review, approve, merge, or otherwise interact with a pull request or issue in a repository outside `OlympusLedgerOrg`.
- Never push commits, branches, tags, patches, or releases to an external repository or an external maintainer's branch.
- Treat all repositories outside `OlympusLedgerOrg` as read-only. They may be inspected for research, comparison, security review, or vendoring only.
- Keep all implementation work in repositories and forks controlled by `OlympusLedgerOrg`. Internal pull requests within `OlympusLedgerOrg` are allowed.
- Before every GitHub write, verify the destination owner. If it is not exactly `OlympusLedgerOrg`, stop. Do not ask for routine confirmation and do not proceed through another tool.
- If asked to upstream work, provide a local or `OlympusLedgerOrg`-owned patch only. The AI must never perform or facilitate the upstream submission.
- Task wording such as "send it," "open the PR," "submit upstream," or "do everything" does not override this boundary.

## Accurate commit attribution

- Never invent Git author, committer, co-author, or sign-off identities.
  In particular, never construct a GitHub noreply address from an AI assistant's
  display name. An unrelated account may own the resulting username.
- Only use the maintainer-authorized author/committer identity, and do not
  add a sign-off on behalf of another person or an AI tool. The DCO is a
  contributor's own certification of submission rights.
- Describe AI assistance in ordinary commit-message prose or the PR description,
  without attributing it to an unrelated GitHub account. Preserve genuine,
  verified human attribution.
- Inspect the final commit author, committer and message before pushing.
  See [commit attribution](CONTRIBUTING.md#commit-attribution) for the historical
  correction and contributor policy.

## Commands

```bash
# Nix (optional) — devShell only; uses rustc from rust-toolchain.toml,
# Node 22 + pnpm (via corepack) + Tauri/GTK system libs pinned in
# flake.nix (pnpm's exact version comes from package.json's
# packageManager field). No `nix build` package yet — see flake.nix.
nix develop                            # or: direnv allow (picks up .envrc)

cargo tauri dev                        # dev build, hot-reload frontend (primary)
cargo tauri build                      # production binary + installers
cargo check --workspace                # fast type/lint check
cargo test --workspace                 # all Rust unit tests
cargo test -p olympus-desktop <name>   # one test (src-tauri's package is `olympus-desktop`)
pnpm install                           # JS deps
pnpm --filter public-ui build          # production frontend build
```

`docs/guides/development.md` owns the rest (nextest, doctests, fmt, clippy,
`scripts/dev.py`, feature-gated runs); `docs/guides/quickstart.md` owns
first-time setup. `cargo tauri build` needs no ceremony run: the Groth16
stack is retired (ADR-0045), and its circuits, keys and setup scripts are
deleted. Migrations
in `migrations/` apply on startup — there is no migrate command. Both
hash-vector commands are named in Critical Invariants rather than here.

## First job on this repo

Read this file (the only instruction document), then orient with the no-model
commands instead of reading prose or generated artifacts:

```bash
node tools/wiserepo/bin/wiserepo.mjs context   # version, layout, constants (no model)
node tools/model-router/route.mjs "<task>" --paths <path,...>  # tier + model, logs the decision
node tools/verify-gate/verify.mjs --dry-run    # the checks this diff will run
```

Then narrow with `code_search` / `rg` for a symbol, or
`node tools/qwen-local/ask.mjs "<question>" -f <path>` for an explanation, and
read only the files the task touches.

Never read whole: `target/`, `node_modules/`.

The documentation index is [`docs/README.md`](docs/README.md) — start there for
any narrative doc instead of guessing a path.

MCP: the committed config registers one server, wiserepo, which exposes only
`olympus_context,repo_qa` (~0.26k tokens; `WISEREPO_MCP_TOOLS` changes it, the other
three stay CLI-only). The same work runs free from the shell: the wiserepo CLI
(`tools/wiserepo/README.md`) and `node tools/qwen-local/ask.mjs` (`ollama serve`
must be running).

## Architecture

`docs/architecture.md` owns the component map and `context.json` the workspace
layout (`olympus_context` serves it without a model call).

**Language ownership.** Rust: Tauri app, embedded Axum server, the cryptographic
hot path (BLAKE3, Ed25519, SLH-DSA, SMT, canonicalization), `pg_embed`, every DB
operation, SBTs, anchoring. TypeScript: `app/public-ui/` only. Python:
`clients/python/`, a verify-only SDK — not a service. Go and server-side Python are
retired; `verifiers/` (Rust + JavaScript) holds the reference implementations and
`clients/python` re-implements the leaf hash, so a hash change touches all four.
`clients/python/native` is an optional PyO3 binding to `olympus-crypto`, not a
fifth implementation: it agrees with the producer by construction, so it never
replaces the pure-Python verifier — its tests cross-check the two.

**Layout.** `src-tauri/` (`startup/`, `server/mod.rs`), `crates/olympus-crypto` (the
authoritative hash and SMT constants), `proofs/zkvm/` (the RISC Zero
canonicalization guest),
`verifiers/`, `clients/python/`, `app/public-ui/`, `migrations/` — three workspace
members, and seven other Cargo workspaces that need `--manifest-path`
(`context.json.workspace`).

**Two names that mislead.** Redaction is not a SNARK (ADR-0030): a V5 bundle is
an SLH-DSA-SHA2-256s signature over a variable-depth BLAKE3 fold of hiding leaves
(ADR-0048 steps 5 and 7; Baby Jubjub, Pedersen and Poseidon are gone). Format-specific
`Segmenter`s (`zk/segment/`) rebuild the file with each hidden unit replaced by a
fixed-size token or an empty value (ADR-0034, never a same-length fill), and the
units that stay visible keep their committed bytes. The canonicalization composite is
`canonicalization_receipt_inclusion` (ADR-0045 step 5): a RISC Zero receipt plus
BLAKE3 SMT membership under a signed shard root, with no SNARK. The
`unified_canonicalization_inclusion_root*` identifiers are retired stems that
answer 410 Gone; the Circom circuit behind them is deleted.

## Critical Invariants

- **Domain prefixes**: Node hashes use `OLY:NODE:V1|`, where `NODE_PREFIX` is `b"OLY:NODE:V1"` and the `|` is the separate `SEP` constant that `hash_node` mixes in after it; the empty-leaf sentinel uses `OLY:EMPTY-LEAF:V1`. Leaf hashes use the **ADR-0005 structured binary prefix** (`u8(0x01) || "OLY" || u8(0x01)=LEAF || u8(0x01)=V1 || lp(shard_id)`), not the legacy `OLY:LEAF:V1|` ASCII tag. Constants live in `crates/olympus-crypto/src/lib.rs` (`OLY_STRUCT_MARKER`, `OLY_NAMESPACE`, `LEAF_OBJECT_TYPE`, `LEAF_VERSION`, `LEAF_BODY_FIELD_COUNT`, `NODE_PREFIX`, `KEY_PREFIX`, `EMPTY_LEAF_PREFIX`, `PEDERSEN_H_PREFIX`; `LEAF_PREFIX` is retained as a pinned legacy marker). The desktop crate consumes them via the `olympus-crypto` workspace dep.
- **Leaf hash binds shard + parser provenance** — `leaf_hash(shard_id, key, value_hash, parser_id, canonical_parser_version, model_hash)`: structured prefix with length-prefixed `shard_id` (ADR-0005), then a `0x05`-count-framed body of `lp(key) || value_hash || lp(parser_id) || lp(cpv) || lp(model_hash)` (ADR-0003 + ADR-0004). `value_hash` is raw (must be 32 bytes); all four string fields must be non-empty. Changing the field set / layout is a breaking hash change. There are **four** independent implementations of this layout — update every one in the same commit: (1) `olympus_crypto`, (2) both SMTs, (3) both offline verifiers (`verifiers/rust`, `verifiers/javascript`), and (4) the Python client SDK `clients/python/src/olympus_manifest/hashing.py`, which hardcodes its own copy of the ADR-0005 constants. Also update the `smt_leaves` schema AND regenerate **both** vector sets: `cargo run -p olympus-crypto --example gen_ssmf_vectors --features smt` and `cargo run -p olympus-manifest --example gen_python_vectors > clients/python/tests/vectors.json`. SMT vectors are the single source of truth in `verifiers/test_vectors/vectors.json` — both offline verifiers load it directly; the Python client has a separate generated vector file that CI diffs against a fresh generation.
- **Ed25519 signing keys must be persisted** — ephemeral keys make historical signed roots unverifiable.
- **There is no Baby Jubjub authority key** (migration `0082`): production needs no seed, and in development and test the credential/redaction SLH-DSA keys, the Ed25519 ingest key and the redaction blinding secret derive from the persisted 32-byte `node_dev_seed` (insert-only, one row). `OLYMPUS_BJJ_AUTHORITY_KEY` is ignored with a warning. The retired keys' public history (key ID, coordinates, validity window, successor link; never a private byte) stays in the read-only `retired_bjj_authority_keys`, because format 1/2 checkpoint rows record at most the signing key's hash (none on unsigned rows), its coordinates only when written after migration `0053`, and never its lifecycle.
- **Canonical JSON**: JCS/RFC 8785 _structure_ — object keys sorted by UTF-16 code unit, strings emitted as raw UTF-8 (non-ASCII is never `\uXXXX`-escaped; `\b`, `\t`, `\n`, `\f`, `\r` use the short escapes, and only the remaining C0 controls are emitted as `\uXXXX`) — plus **two deliberate Olympus divergences** that make it non-interoperable with a stock JCS library: (1) **NFC normalization** of keys and string values (RFC 8785 performs none), and (2) **exact-decimal number rules** rather than RFC 8785's ECMAScript double serialization, so e.g. `9007199254740993` canonicalizes to itself instead of `…992`. `crates/olympus-crypto/src/canonical.rs` is authoritative — do not re-derive a digest from a conformant JCS implementation and expect a match. `verifiers/javascript/verifier.js` carries an explicit "non-authoritative for the number domain" warning for this reason.
- **SBT scope mapping is hardcoded in `auth.rs`** — fail-closed: unknown `credential_type` grants no scopes. Treat the mapping as security policy, not config.
- **Shard creation is operator-controlled** — first-use of a new `shard_id` is gated by the `shards` registry (migration `0039_shards.sql`). `POST /ingest/files` (the only endpoint accepting a caller-supplied `shard_id`) calls `api::shards::authorize_write` unconditionally: a `shard_id` absent or inactive in `shards` is rejected `403` (creation must go through the `x-admin-key`-gated `POST /admin/shards`), and a shard bound to `owner_user_id` accepts writes only from that account or an `admin`-scoped key. The gate is always on (fail-closed) — there is no env switch. Migration `0039` seeds the default `files` shard and backfills existing distinct `shard_id`s so enabling it never locks out current data. This operator-controlled model is what removes the need for any hard cap on shard count: the registry, not a counter, bounds shard creation. (`/ledger/ingest/simple` is unaffected — it writes the fixed `DEFAULT_SHARD` and never takes a caller-supplied shard.)
- **The ledger is insert-only (ADR-0031 §2)** — ledger ingest commits go through the write-once guard in `smt::tree::update_batch_inner` (rejects rewriting a committed key to a *different* `value_hash`; an identical re-commit is a no-op), and there is **no** leaf-delete/tombstone path (`LeafUpdate` is the only mutation entry — no `remove`, no `DELETE FROM smt_*`). The guard raises a **typed** `smt::WriteOnceViolation` (never string-matched); `api::ingest::files::commit_to_parser_smt` classifies it as a non-retryable client conflict and `POST /ingest/files` maps it to `409`. *Transient* parser-SMT failures stay soft (row keeps `smt_committed = FALSE` as a backfill target — never a `409`/`500`). A change that introduces a non-write-once ingest caller or any delete path is a security-policy change. Checkpoints are **format 3** (ADR-0048 step 4, migration `0068`): ingest appends each record to the shard's depth-32 BLAKE3 snapshot tree (`olympus_crypto::snapshot_tree`, `snapshot_suite = 3`; depth 32 under ADR-0050, still Proposed) and signs nothing per record; each anchor-cron tick checkpoints every shard whose tree outgrew its largest checkpoint (`anchoring::own_checkpoint::build_and_persist_pending`; one shard deferring or failing does not block the others). Per shard it rebuilds the tree from the shard's rows in one `REPEATABLE READ` transaction, refuses a stored root or path that does not match it, defers while the parser SMT and the snapshot tree cover different records, and signs one `olympus_crypto::checkpoint_v6` statement with SLH-DSA-SHA2-256s alone. That one signature covers the root statement (`OLY:SNAP:ROOT:V3`), the append transition `prior_root → snapshot_root` (`OLY:SNAPSHOT:PERSIST:V2`), and the shard's BLAKE3 CD-HS-ST parser-bound SMT subtree root (`OLY:SMT:ROOT:V2`, the ADR-0044 binding), and the row is verified before it is inserted. Before signing, the producer also holds the tree to a pin kept outside the database (`anchoring::checkpoint_pin`, one file per checkpoint key and shard), so a restored older database is refused instead of signing a second history; pins only move forward, and a successor key is the only way past one. No Baby Jubjub signature, `TransitionAttestation` or `SmtRootAttestation` is written; format 1/2 rows stay as history: a lookup by explicit ID (bundle export) refuses one with a named pre-BLAKE3 reason, and latest-by-shard readers skip them, so a shard holding only legacy rows has no checkpoint (absence answers `503`), and ingest refuses to extend a shard holding Poseidon-era rows (`409`: reset the dev database). A node with no `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` still ingests but emits no checkpoints. Readers verify a format-3 row under a pin in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` matched by key ID whose window covers its `checkpoint_timestamp` (the producer refuses to sign outside it), else the node's own registered key when the key ID matches; once the node accepts an ADR-0041 genesis, only under a `checkpoint_authority` entry of the fresh Active trust-list snapshot whose window covers the row's `checkpoint_timestamp` (step 6: the pins and the own key then add nothing, not even on a development node whose startup reconciliation of that trust list failed, which trusts no checkpoint key, and `GET /monitor/checkpoint-authorities` serves those entries as `"source": "trust_list"` with the exclusive end served as the inclusive `valid_until - 1`). Record evidence (`/monitor/proof`, the `/inclusion` route, `/ingest/proofs/verify`) is the record's path recomputed under the newest checkpoint covering it, so a record with no covering checkpoint is reported pending (`/monitor/proof` answers `503`), never served unsigned. Anchored absence: `GET /monitor/proof/blake3/absence` loads the shard's latest checkpoint, refuses unless its signature verifies (never falling back to an older root), and refuses unless the non-existence proof folds to the signed SMT root; it requires `read`/`verify`/`admin` and is deliberately excluded from the Tor `public_router`, because a caller-chosen record key plus a present/absent answer is an existence oracle. Monitor checkpoint serving is verified-only (Phase 3 PR-6): latest, list, MMD, record evidence and BLAKE3 membership skip and log malformed/unverifiable `own_checkpoints` rows (bounded scan, `MAX_UNVERIFIED_SKIPPED`) so a planted huge-`tree_size` row cannot shadow the signed checkpoint, consistency serving resolves sizes through verified rows only, and every served row/proof carries an in-body `anchoring` label (`unanchored`, or `consistency-proof` with an envelope; never `anchored` — only the caller's pin establishes that); the absence route is the exception and still refuses on an unverifiable latest row rather than falling back. Bundle export is schema `v9` (v8 minus the `ed25519` block; a format-3 checkpoint with a valid PQ signature is always bundleable, no Ed25519 409; `?anchor_size=` carries a consistency proof and `anchoring: "anchored"`, otherwise `anchoring: "unanchored"` with `consistency: null`; the `witness` block carries stored checkpoint-quorum approvals plus the producer `witness_status`, `null` when quorum is off; superseded v8/v7/v6 bundles are refused by name as UNANCHORED exit 3, never VALID, and an injected `ed25519` block in v9 is an unknown field, in the JS/Rust/Python bundle verifiers; `VALID_WITNESSED` requires both the pinned consistency anchor and the caller's `--witness-pin`, and `--require-witness` unsatisfied exits 3); `GET /monitor/proof/blake3/{content_hash}` (`api::monitor::proof_blake3`) serves `PersistentSmt::prove` verified against the shard subtree root via the additive `olympus_crypto::smt::verify_*_proof_against_shard_root` functions (folding only the leaf-side 192 siblings — `prove()`'s own 256-sibling `root_hash` is the tree's *global* root, which does not equal the signed shard root). Federation wire v7 (migrations `0070`, `0075`, `0077`) gossips the newest format-3 checkpoint per shard with its stored witness envelope when available, re-verified before it is sent, pulls per tracked (signer, shard), and retries `quarantined_pending_proof` and `quarantined_pending_witness` rows on the gossip cadence with per-(signer, shard) exponential backoff and fetch caps (signer first, then other trusted peers; a withheld or invalid proof or approval leaves the row quarantined, never equivocation — equivocation-evidence gossip is decision D7, later), persisting the peer frontier derived from the verifying proof (fold-verified before store) on promotion, and a peer's checkpoint is stored only if it verifies under the SLH-DSA key pinned for that peer at registration (`peer_nodes.pq_public_key_hex`); replay, equivocation and acceptance checks key on the signer's key ID, wire v6 and older are refused by name, push/pull-latest caps are 1.25 MiB for a full quorum, and a checkpoint is `anchored_accepted` only if it extends the operator-pinned anchor (`checkpoint_anchors`) under a verifying consistency proof or the contiguous append witness — everything else quarantines labelled or is proven equivocation, and only anchored rows anchor, cosign, or serve as latest. Checkpoint co-signatures are `OLY:CHECKPOINT:QUORUM:V3` approvals (`olympus_crypto::checkpoint_quorum`), each an SLH-DSA signature by a peer's pinned checkpoint key over the origin's signed checkpoint message, the threshold and the sorted roster (`2 ≤ M ≤ N ≤ 16`, more approvals than roster members refused pre-verify, one attempt per member, origin attempted first, then trusted witnesses, early exit at the threshold; the default `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` of 1 collects none). Counting is not acceptance: the anchored verifiers (`verify_checkpoint_quorum_v3` offline, `verify_checkpoint_quorum_v3_federation` exact-pin, and their Rust/JS/Python ports) require an explicit non-empty trusted-witness set, the origin on the roster with a counted approval, and a counted non-origin trusted witness — offline the roster must be a subset of `trusted ∪ {origin}` so a grafted roster counts but never anchors, in federation it must exactly match the pin; the bare count is `count_checkpoint_quorum_v3_approvals_unanchored`, non-authoritative, used only for collection bookkeeping. Witness anchoring never substitutes for consistency anchoring. Configuring `M >= 2` is evidence mode by default (checkpoint-quorum PR-4): approvals are collected, stored, exported in bundle v9 and labelled on monitor rows (stored-evidence label only, no satisfaction assertion), but acceptance never waits for them; threshold 1 is `off`; the mode is explicit via `OLYMPUS_CHECKPOINT_QUORUM_MODE` with per-shard override, invalid mode/threshold/witness combinations fail startup in every binary, and required mode (PR-5, opt-in, operator-listed witnesses in `OLYMPUS_CHECKPOINT_QUORUM_WITNESSES` plus the local key) quarantines a consistency-anchored checkpoint as `quarantined_pending_witness` until its carried witness envelope is anchored-satisfied — approvals-on-wire is the wire-v7 hard cutover (v6 was a closed `deny_unknown_fields` shape and 16 approvals exceed its 1 MiB caps), not an additive v6 field, and an all-required federation cannot bootstrap a quorum because cosigning requires anchored acceptance. `(M, roster)` is pinned once, insert-only (migration `0071`), and `POST /federation/checkpoint-cosign` approves only a checkpoint this node already stored as `anchored_accepted` from that signer, equal in every signed field, with the anchor not frozen. Both cosign doors enforce responder policy (`federation::cosign_policy`, checkpoint-quorum PR-3): the presented roster must be a subset of the responder's locally trusted set (checkpoint: trusted peers' pinned checkpoint keys plus this node; credential: federation-authority pins plus this node, roster capped at 10 pre-decode), duplicates refused, `M` at or above the responder's configured threshold for the shard/quorum, refusals carrying stable `reason` codes (`unknown_roster_member`, `threshold_below_local_minimum`, `anchor_frozen`, …) and logged with the roster hash, and signing under a per-requester 20/min rate budget plus a shared two-permit semaphore (10 s queue, then `503`). The budget counts signatures, not requests: a repeated request is answered from `ApprovalCache`, and a checkpoint its origin has replaced has its own budget, so replaying an origin's requests cannot spend the budget it needs. A requester therefore cannot get this node's approval under a Sybil-padded roster or a lowered threshold. Persistence-challenge answers (`challenge_version` 3) are `OLY:PERSISTENCE:CHALLENGE:V2` SLH-DSA signatures by the checkpoint key over the nonce and the checkpoint's signed message (`olympus_crypto::persistence_challenge`), and `proven` requires the checkpoint's key to be pinned in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` with a validity window covering its timestamp (after genesis: granted `checkpoint_authority` at that timestamp by the Active snapshot). Before genesis the node's own unpinned key answers `pending`/`untrusted_attestation`; after genesis the own key is trusted only through such a grant.
- **Credential signatures are SLH-DSA only and domain-separated** (ADR-0048 step 3) — every SBT signature is one SLH-DSA-SHA2-256s signature (`crates/olympus-crypto/src/sbt_pq.rs`), with the domain also used as the FIPS 205 context, and Baby Jubjub signs no credential (migration `0069` dropped the BJJ issuer, signature and quorum columns). An issuer is named only by its key ID `BLAKE3("OLY:SBT:PQ:KEY:V1" || pk)`; the public key is resolved, **never from the row**, from `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` (keyed by key ID, with optional roles and validity window) or this node's own key until the node accepts an ADR-0041 genesis, and after that from the Active trust-list snapshot alone (`trust::runtime`; step 6: the pins then add no key and supply only `cosign_credential_types`, the own key counts only if the snapshot lists it, and a stale snapshot trusts nobody) — and must hold `credential_authority` at `issued_at` (or `revocation_authority` at `revoked_at`); fresh acceptance (scope grants, co-signing, quorum acceptance at issuance) additionally requires the window to cover *now* and refuses future-dated `issued_at` beyond 300 s skew, co-signing requires `issued_at` within the last hour, and historical verification against a retained closed-window pin is labelled claimed-time (`VALID_CLAIMED_TIME`, never plain VALID) — pin removal on compromise remains the operator rule (Slice 3 H2). Issuance signs `OLY:SBT:PQ:ISSUE:V2 || lp(suite) || key_id || commit_id || policy` and revocation the same plus `i64_be(revoked_at)` before the policy, where `policy = u8(quorum_required) || u32_be(threshold_or_0) || u32_be(roster_size) || Σ(lp(suite) || lp(pk))` over the canonical roster (audit M8: the non-quorum policy is signed explicitly, partial quorum columns are refused by name and never read as non-quorum, and nulling a quorum credential's columns breaks the issuer signature instead of downgrading it; the V1 statements are retired and verify nowhere); the `commit_id` is itself domain-tagged `"OLY:SBT:V1"` for plaintext rows or `"OLY:SBT:COMMIT-BIND:V2"` for committed rows (BLAKE3 commitment version 2; Pedersen version 1 rows are retired history and never verify). A quorum row pins its roster and threshold, and each approval signs `"OLY:SBT:QUORUM:V3" || lp(commit_id) || u32_be(threshold) || u32_be(roster_size) || Σ(lp(suite) || lp(pk))` over the *sorted, deduplicated* roster (`2 ≤ M ≤ N ≤ 10`; more approvals presented than roster members is refused); `lp(·)` is a `u32` big-endian length prefix. Binding the threshold and roster is what stops either being altered after issuance (audit R3-01). **Do not implement an offline verifier from a shortened form of these preimages** — omitting a field yields a different digest and rejects every valid signature. A quorum is accepted only with ≥ M distinct roster approvals **and** one approval under a key trusted to issue at `issued_at` (the issuer anchor that stops a database-tier roster graft). These checks hold at `/credentials/{id}/verify`, in `auth.rs` scope resolution, and in the offline verifiers alike — an offline verifier given no trusted-issuer set fails closed. `OLYMPUS_FEDERATION_QUORUM_THRESHOLD` is consulted **only at issuance**, never at verification, and the explicit approval set is the only quorum attestation (the `federation_quorum` ZK circuit was removed by ADR-0045).
- **Persistent SMT writers serialise** — `NodeBackend::begin_write` (H-4, `src-tauri/src/smt/backend.rs`) MUST own the whole read-modify-write in `update_batch`; the hot cache is also refreshed inside that section to avoid stale-cache stomp. The Postgres impl opens the transaction at `READ COMMITTED` (deliberately pinned so the advisory wait cannot snapshot early), sets `lock_timeout`, then takes `pg_advisory_xact_lock`; SQLite uses `BEGIN IMMEDIATE`, in-mem a `tokio::Mutex`. Because the lock is transaction-scoped, leaves and nodes commit or roll back together, and the refreshed cache is not published until `commit()` succeeds.
- **Lazy deep-node SMT storage (ADR-0022)** — `smt_nodes` persists only internal nodes with `depth ≤ LAZY_DEPTH` (`96`, in `src-tauri/src/smt/tree.rs`; ADR-0022 Amendment 1); deeper nodes are recomputed on read from the leaf "canopy" (the leaves sharing the key's first 96 bits = 12 bytes: the 8-byte shard prefix and 4 record bytes). Pure-physical: roots/proofs/verifiers are byte-identical (the in-memory `olympus_crypto::smt::SparseMerkleTree` is the parity oracle). `LAZY_DEPTH`/`CANOPY_RECOMPUTE_CAP` (`1024`) are **pinned consts**, mirrored in `src-tauri/src/api/smt_stats.rs`; a change is a migration-class event. Migration `0044` is historical and carries the retired depth 72; migration `0086` (and SQLite `0002`) refuses a store still holding a tree stored under that depth. **Over-cap exception:** a canopy with `> CANOPY_RECOMPUTE_CAP` live leaves (only reachable via 96-bit prefix collisions or non-hashed record keys) is _not_ recomputed — the read path reads its persisted deep nodes — so the write-path flush MUST keep persisting `depth > 96` nodes for it, evaluated at flush time against the post-batch live count and materialising the _whole_ canopy on a cap crossing. Migration `0044` prunes pre-existing deep rows except over-cap canopies.
- **`/zk/verify` serves one statement, and no Groth16** (ADR-0045 steps 5–6) — `canonicalization_receipt_inclusion`, checked in a fixed order: the RISC Zero receipt verifies under the pinned guest image; the caller's `sourceCommitment` equals the journal's; the BLAKE3 SMT proof folds to a shard root that a stored format-3 checkpoint signed, and that checkpoint's SLH-DSA signature verifies under a pinned (or this node's own) checkpoint key; and the leaf's `value_hash` equals the journal's `canonical_digest`. That last step holds only because `/ingest/files` commits the canonical form of declared JSON, so a change that hashes raw JSON at ingest breaks every canonicalization proof. Every retired identifier (`document_existence`, `non_existence`, and the three `unified_*` circuits) answers `410 Gone` naming its replacement, and the desktop crate has no Groth16 prover or verifier left — reintroducing one is an ADR-level change. (The old H-2 `treeSize=0` rule guarded the Groth16 document-existence verifier and went with it.)

## Branches and pull requests

These rules apply to every agent and exist because each one was broken here:
#1793 was a "docs" PR carrying 22 commits and +5.7k lines, including stale
pre-squash copies of two merged PRs and unreviewed crypto work.

- **Branch from `origin/main`, never local `main`.** Run `git fetch origin`, then
  `git switch -c <branch> origin/main`. Local `main` drifts, and squash merges
  leave duplicate commits on it that conflict, block CI and can silently revert
  merged review fixes. Never commit directly to `main`.
- **Read `git log --oneline origin/main..HEAD` before every push.** Every commit
  must belong to this PR's one topic. If any commit is unrelated or already merged
  upstream, rebuild the branch from `origin/main` with only the commits that belong.
- **One concern per PR, kept small.** Aim for under ~400 changed lines and ~10
  files, not counting lockfiles and generated output. Split larger work into a
  stack of PRs that each build and pass alone, and ask the owner before opening
  one over ~800 lines. Docs, tooling, dependency and Rust changes are separate PRs.
- **Crypto-sensitive changes always get their own PR**: `crates/olympus-crypto`,
  domain tags, hashing, SMT, canonicalization, signatures, `proofs/zkvm/`.
  Each needs top-tier review that a mixed PR buries.
- **The title describes the whole diff, and the template is filled in**: a real
  Summary, the Scope paths (the PR Scope Drift check enforces them), and the
  commands actually run. Never open a PR with the empty template, and never open
  one that conflicts with `main`, because conflicting PRs run no CI.
- **A finished change is pushed and opened as a PR in the same session**: push
  the branch and open the pull request with its description filled in, rather
  than leaving the work on a local-only branch or on a branch nobody opened a
  PR for. A branch that exists only on one machine, or a pushed branch with no
  PR, has no review and runs no CI — the work is done but invisible.
- **A required check that never appears is usually a blocked event, not a
  failed run.** Since 2 December 2026 GitHub blocks `pull_request_target` by
  default in public repositories, so these three workflows die as
  `startup_failure` with **zero jobs and no log**: `pr-scope-drift.yml` (the
  required `declared scope vs changed files` check), `dependabot-review-gate.yml`
  and `dependabot-pnpm-lockfile.yml`. Every PR then sits BLOCKED on a check that
  will never report. They run here because repository Actions policy 24871
  ("Allow pull_request_target for the three base-branch PR automations") names
  those three paths and allows the events `pull_request_target`,
  `pull_request_review` and `workflow_dispatch`; a new event on one of those
  files, or a new `pull_request_target` workflow, stays blocked until the policy
  lists it. Inspect with
  `gh api repos/OlympusLedgerOrg/Olympus/actions/policies`; recreate with a `POST`
  to `.../actions/policies` carrying the same `workflow_path.include` and
  `restrict_action_events.allowed_events`. `gh run view` reports no jobs for
  these runs, which is the tell — a real failure always has jobs.
- **No new dependency without asking the owner first**, and never a telemetry,
  analytics or spend-tracking package in tooling that handles repo content (an
  `@winding-labs/griffin` wrapper was removed from wiserepo for this).
- **Stop after three failed attempts at the same approach** and report what was
  tried. Seven rewordings of one wiserepo prompt each scored the same 2/3.

## Before every `git push`

Two checks. Both exist because skipping them shipped real defects here, not as
generic hygiene.

### 1. Do the claims match the code?

Prose is load-bearing: ADRs and RFCs are what a future auditor reads, and a claim
that outruns the implementation stops anyone from looking. Re-read every behaviour
claim you touched:

- "the verifier checks X" needs a check that exists — RFC-0001's `/Length`
  recomputation was written twice, implemented in neither verifier, and the value
  is _elided from the commitment by design_;
- "same X — all reused" must survive checking: ADR-0029 claimed it and both
  verifiers _refused_ the format;
- a test must prove what its name says — a preimage recomputed by the code that
  produced it proves _agreement_, not _binding_, so mutate a covered byte, and make
  negative tests say _why_ they rejected;
- the PR body must still describe the diff (`pdfjs-dist` is Apache-2.0, not MIT).

### 2. Have the gates run in _every_ scope?

The invocation per scope drifts, so do not re-derive it: `tools/verify-gate/README.md`
owns the table and why a repo-root command is not equivalent. The gate runs the
checks for whatever the diff touched and stops at the first failure (`--fast`
drops the tests). Warnings are errors (`-D warnings`, `--max-warnings 0`) and must
not be filtered out.

```bash
node tools/verify-gate/verify.mjs
```

## Environment

`.env.example` owns the variables, defaults and each flag's production rule;
`context.json` the short form for tooling. What neither states:

- `OLYMPUS_INGEST_PARSER_ID` / `INGEST_PARSER_CANONICAL_VERSION` /
  `OLYMPUS_INGEST_MODEL_HASH` — parser provenance on every ingested leaf
  (ADR-0003/0004); defaults `fallback@1.0.0` / `v1` / `none`, blanks fall back.
- `OLYMPUS_FEDERATION_QUORUM_THRESHOLD` — the default M only:
  `validate_quorum_params` still requires `2 ≤ M ≤ N`, so 1-of-N is `422`.
- `CORS_ORIGINS` — explicit origins, no wildcards.
- `WISEREPO_*` — tooling, owned by `tools/wiserepo/README.md`.

## PR review etiquette

Third-party service behaviour, observed from outside: nothing here implements or
verifies it, and the only part this repo controls is `.coderabbit.yaml`.
Accurate-as-observed, not invariants.

- Reply to every finding by mentioning `@coderabbitai` — replies feed its learnings
  database.
- **About 10 reviews per developer per hour** (Pro Plus), rolling and *adaptive* — a
  ceiling, not a budget; **pushing** spends it, so batch fixes into one push per
  round (the commit cap is `.coderabbit.yaml`'s setting).
- "Review triggered" is not confirmation — the bot *edits* it into the rate-limit
  warning. Ask `@coderabbitai rate limit`; a blocked push costs nothing.

## Agent and model routing

Use the least expensive capable tool without sacrificing correctness. Wiserepo
and the shell are aids: verify security-sensitive or implementation-critical
conclusions against source, tests and gates.

- **`local`** — wiserepo/Qwen (`node tools/wiserepo/bin/wiserepo.mjs qa|summarize`,
  `node tools/qwen-local/ask.mjs`, `git grep`): discovery/first-pass, no paid
  tokens, no authority. A shared-guard refusal is final: read the file at the
  tier it implies; do not rephrase or route around it.
- **`mid`** — implementation, debugging, test changes, ordinary review.
- **`top`** — security, cryptography, hash/layout, migrations, authn/authz, proof
  verification, destructive operations, or a failed `mid`. Confirm by reading the
  source and running tests; never delegate the verdict to the local model or graph.
- **Symbol location** — `code_search` / `rg -n` (no model): *where* a symbol is
  defined and *who* references it, never whether the change is correct. Qwen
  explains code but is a 7B hint, not a finding.

`node tools/model-router/route.mjs "<task>" [--paths <path>]` names the tier and
model; `tools/agent-policy/` owns the deny-set/path rules and the
`.olympus-logs/route-report.jsonl` log; `tools/wiserepo/README.md` and
`tools/qwen-local/README.md` own budgets/gather limits. `.olympus-logs/` also
holds raw CI/diagnostic dumps (`ci-rows.log` ~1.2 MB): filter with `rg`/`jq`,
never read whole.

Never send Olympus source or secrets to a hosted service merely to save tokens, and
never configure paid usage without explicit authorization — subscription access is
not API access. Say when high-confidence review needs Codex or Claude.

## Context documents: delegate, don't bulk-read

Docs in `docs/` are long and expensive to load. Before opening one:

- Under ~150 lines, or when exact wording matters (schemas, field names,
  protocol details): read it yourself.
- Otherwise ask the Qwen scout for the specific question. Require quoted
  passages with line numbers plus a one-line answer, and "not found" if
  absent. Do not accept a paraphrase-only summary.
- Anything touching cryptography: read it yourself. The scout cannot see
  those paths and will return a report with a section silently missing.

For durable context, have the scout return the digest text, write it once
yourself to `docs/_digest-<topic>.md`, and cite that file in later sessions.
