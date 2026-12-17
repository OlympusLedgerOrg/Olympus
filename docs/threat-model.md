# Olympus Threat Model

*A plain-English summary for auditors, policymakers, and grant committees.*

> **v0.10 court-readiness statement — read this before the mitigation
> tables.** Olympus v0.10 no longer depends on a trusted setup: ADR-0045
> retired Groth16, and ADR-0048 replaced Baby Jubjub/Poseidon/Pedersen
> evidence with BLAKE3 + SLH-DSA. The red-team fixes
> formerly tracked as OTS-1, OTS-2, GRV-1, and CKPT-1 are implemented
> in the current tree. See
> [`docs/court-evidence.md` §0](court-evidence.md#0-v010-court-readiness-statement--read-this-first)
> for the full statement.

---

## What Problem Are We Solving?

Institutional records — budgets, contracts, audit responses, meeting minutes — are
supposed to be trustworthy and permanent.  In practice, they can be quietly edited,
deleted, or buried without anyone noticing.  Olympus is designed to make such
tampering **detectable**, even by someone who was not watching when the original
document was published.

---

## Who Are the Adversaries?

| Adversary | What they might do |
|-----------|-------------------|
| **Institutional official or contractor** | Edit or delete a previously published document to hide inconvenient information. |
| **Database or server administrator** | Directly modify stored records in a way that bypasses application-level controls. |
| **Malicious document submitter** | Submit a forged or altered document and claim it is the authentic original. |
| **External attacker** | Compromise the server hosting the ledger and rewrite history. |
| **Future quantum adversary** | Record today's public keys and signatures, then forge signatures or read key agreement once a large quantum computer exists. |

Olympus does **not** assume any single party is honest.  It is designed so that
independent observers can verify integrity without trusting the operator.

---

## The Quantum Adversary

A large enough quantum computer changes which attacks are cheap, not which
records exist.  A future adversary can take a public key published today and
derive its private key, so a signature made in 2026 can be forged in 2046.
That matters here because Olympus's promise is that someone who was not
watching can still verify integrity later.  A verifier who checked a signature
in 2026 and kept the result is unaffected.  A **new** verifier in 2046 is the
one at risk, because a genuine old record and a fabricated one would look the
same.  That is the "harvest now, forge later" problem, and it is the sharper
half of the quantum risk for a court-evidence system.  The other half is
"store now, decrypt later": ciphertext recorded today can be opened when the
computer exists.

Two plain facts about the mathematics:

- **Signatures and key agreement break; hashes weaken.**  The elliptic-curve
  mathematics behind Ed25519 is exactly what a quantum computer
  solves, so signatures become forgeable and key agreement becomes readable.
  (Baby Jubjub, the other elliptic curve Olympus once used, was retired
  by ADR-0048; no live signature or commitment uses it.)
  Hash-based integrity (BLAKE3) is not solved, but its collision strength
  falls: a 256-bit hash gives about 128-bit collision resistance classically
  and about **85-bit** against a quantum collision search, roughly
  4 × 10^25 operations.  That is still far beyond any feasible attack, but it
  is below the 128-bit bar this project otherwise targets, and it must be
  stated rather than assumed away.  A signature scheme cannot raise it; a
  wider hash could.

What Olympus has today, stated plainly:

- The ledger's leaves and tree nodes are BLAKE3, so a quantum computer weakens
  them but does not break them outright.  The ~85-bit ceiling above is theirs.
- Checkpoints carry one SLH-DSA-SHA2-256s signature (FIPS 205, hash-based;
  ADR-0048 step 4), which covers the file-commit snapshot root, its append
  transition and the shard's SMT root; federation checkpoint co-signatures
  and persistence-challenge answers use the same scheme, and so do SBT
  credentials and their quorum approvals (ADR-0048 step 3).  Its security
  rests on SHA-2, so a quantum computer weakens it as it weakens a hash and
  does not break it.  Checkpoint evidence (bundle v9) has no Ed25519 leg.
  Ed25519 remains load-bearing elsewhere — dataset headers, signed admin
  requests, the persistent ingest key, signature-envelope/hybrid suites,
  Tor onion identity, RFC 3161 CMS algorithm recognition, and historical
  redaction V4 verification — and those uses are forgeable by a future
  quantum adversary.  ML-DSA is not implemented.
- API keys are independent secret material (epoch 2, migration `0078`):
  they are not derived from any signing key.  The epoch 1 keys that were
  derived from a Baby Jubjub private key were all revoked by that
  migration, precisely because one break of that curve would have yielded
  the API key.
- Redaction V5 is an SLH-DSA signature over a BLAKE3 fold of hiding
  leaves, and no Groth16 proof, Pedersen commitment or pairing remains
  in the live proof layer (ADR-0045, ADR-0048).  The RISC Zero
  canonicalization receipt carries its own proof-system assumptions;
  historical redaction V4 bundles still verify under Ed25519.
- Federation transport is Tor, whose onion identity and handshakes are also
  elliptic-curve.  External RFC 3161 and Sigstore/Rekor timestamps are
  RSA/ECDSA and will break independently of anything Olympus does.
- The Rust hybrid signature envelope supports Ed25519 and SLH-DSA-SHA2-256s
  behind an optional feature (ADR-0046). The live dataset and signed-request
  paths still require classical signatures. ML-DSA is not implemented
  (envelope-policy vectors only; they do not verify ML-DSA authenticity).
  ADR-0038's post-quantum encryption envelope has conformance vectors.
  Its ML-KEM implementation is future work.

What this means for a claim:

Olympus does **not** claim to be post-quantum, and it is not PQ-only:
checkpoint, credential and redaction evidence verify with no Ed25519
assumption, but Ed25519 remains load-bearing in the paths listed above
and ML-DSA is not implemented.  It claims that the ledger's hash-based
integrity is weakened, not broken, by a quantum adversary, that
post-quantum signatures ship for the evidence paths above, and that
post-quantum key establishment is designed but not yet shipped.  No
claim above roughly **85-bit** quantum collision resistance is made for any signed artifact built on a 32-byte digest until the ledger hash
itself is widened, because widening only the signed digest would not raise
record integrity.  The SBT and quorum statements use a different construction,
and their exact bound is an open question in ADR-0047.  The
per-artifact requirements, including which classes need confidentiality, which
need future re-verification, and which need neither, are decided in
[ADR-0047](adr/ADR-0047-post-quantum-requirements-per-artifact-class.md).

---

## What Does Olympus Protect Against?

### 1. Silent After-the-Fact Modification
Every document committed to Olympus is fingerprinted using a cryptographic hash
(BLAKE3).  The hash is computed from the exact bytes of the document.  Changing
even a single character produces a completely different hash, making any edit
immediately detectable by anyone who saved the original hash.

### 2. Retroactive Deletion or Reordering of Records
All ledger entries are chained together: each new entry includes the hash of the
previous entry.  Breaking or reordering this chain is mathematically equivalent
to changing a fingerprint — it cannot be done without detection.

### 3. Forged Audit Proofs
Each checkpoint is signed with the operator's persistent checkpoint key under
SLH-DSA-SHA2-256s.  A signed checkpoint commits to the shard's BLAKE3 snapshot
root (every record so far, in order), the append step from the previous root,
and the shard's SMT root.  A verifier can check the signature independently
against the operator's published checkpoint public key and confirm no
documents were added, removed or reordered after signing.

### 4. Over-Redaction or Secret Redaction
When a document is released with portions redacted, Olympus can prove
that the redacted version is derived from the same original that was committed
before the redaction request arrived.  This prevents retroactive
changing of what was in the document before redacting it.

---

## How Does the Protocol Offer This Protection?

```
Document → Canonicalize → Hash → Merkle Tree → Signed Checkpoint → Root-Committed Ledger
```

1. **Canonicalization** — The document is converted to a single, reproducible
   byte sequence regardless of formatting differences.  Two semantically
   identical documents always produce the same fingerprint.

2. **Hashing** — A BLAKE3 cryptographic hash is computed.  This is a one-way
   mathematical function: the hash reveals nothing about the document content
   but uniquely identifies it.

3. **Merkle Commitment** — A batch of document hashes is organized into a
   Merkle tree.  The single root hash of the tree commits to every document in
   the batch.  An efficient "inclusion proof" can later show that a specific
   document was part of that batch without revealing the others.

4. **Signed Checkpoint** — The root is signed with the operator's checkpoint
   key under SLH-DSA-SHA2-256s.  Anyone with the corresponding public key can
   verify the signature is authentic.  (The anchor digest, which commits to
   that signature, is *separately* signed with Ed25519 and submitted to the
   external timestamping services — see §3 of the mitigations table.)

5. **Root-Committed Ledger** — Every signed checkpoint commits to the shard's
   current snapshot root and tree size and to its sparse-Merkle-tree root.  Removing or reordering
   any record would produce a different SMT root than the one already signed
   into a previously-anchored checkpoint, and the divergence is detectable
   against any preserved anchor (RFC 3161 timestamp, Rekor receipt, or
   OpenTimestamps proof).

---

## What Olympus Does NOT Protect Against

- **Key compromise** — If the signing key is stolen, an attacker could sign
  forged headers.  Key management and rotation are outside this protocol.
- **In-band key revocation** — v0.10 has no in-band mechanism for revoking a
  previously-published Ed25519 or checkpoint SLH-DSA key. If an old key is compromised
  after rotation, the published bundle still verifies against the embedded
  pubkey, and revocation is an out-of-band publishing concern. See
  [`docs/court-evidence.md` §6.1](court-evidence.md#61-bundle-byte-identity-and-checkpoint-key-rotation).
  An in-band PKI revocation mechanism is a **v1.0 roadmap item**.
- **Trusted setup** — retired, not pending: ADR-0045 removed Groth16 and
  its ceremony keys/scripts, so no proof Olympus serves or checks needs
  a trusted setup. See [`docs/court-evidence.md` §0 + §5](court-evidence.md#0-v010-court-readiness-statement--read-this-first).
- **Completeness** — Olympus cannot force a government agency to submit all
  records.  It only guarantees the integrity of what it has received.
- **Single-operator deletion** — If the only copy of the ledger is deleted and
  no replicas exist, the audit trail is lost.  Federation (Tor hidden service +
  checkpoint gossip) addresses this.
- **Targeted record withholding by a node** — A node can drop one record it
  accepted while continuing to publish valid checkpoints, and no peer can see the
  omission: federation gossip exchanges checkpoints, never records (ADR-0031
  §3.3). A verifier who asks and is answered can get a non-existence proof
  against the latest signed shard root — the hash route
  (`GET /monitor/proof/blake3/{content_hash}`) returns one with a self-reported
  `server_reports_valid` and does not itself gate on the attestation, while the
  authenticated absence route (`GET /monitor/proof/blake3/absence`) requires
  `read`/`verify`/`admin` and refuses untrusted or non-covering roots. But
  nothing obliges an answer, no response is bound to a challenge or an answer
  time, and peers never learn of it.
  `POST /federation/persistence-challenge` (ADR-0031 §4, decided but not built) is
  the opt-in detector for the record's own submitter, not a peer-coverage
  mechanism.
- **Content confidentiality** — Olympus does not encrypt documents.  Access
  controls are a separate concern. Canonicalization receipts reveal lengths and
  deterministic BLAKE3 commitments; those commitments are binding, not hiding,
  so predictable source content remains vulnerable to offline guessing.
- **Post-quantum guarantees** — v0.10 does not claim post-quantum security.
  Hash-based integrity is weakened to roughly 85-bit quantum collision
  resistance (not 128-bit), and the elliptic-curve signatures, the API-key
  derivation, the redaction and ZK privacy, and the Tor transport are not
  post-quantum.  See [The Quantum Adversary](#the-quantum-adversary) and
  [ADR-0047](adr/ADR-0047-post-quantum-requirements-per-artifact-class.md).

---

## Mitigations and Evidence

The table below maps each threat to the concrete mitigation implemented in this
repository, with links to the relevant source evidence.

> **Implementation note:** Python and Go were retired in v0.9.0. The entire
> runtime is now Rust (Tauri 2 + Axum + embedded PostgreSQL). Evidence links
> below point to the current Rust implementation.

### T1 — Silent After-the-Fact Modification

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Preimage resistance | BLAKE3 hash; changing any byte produces a different hash | [`crates/olympus-crypto/src/lib.rs`](../crates/olympus-crypto/src/lib.rs) — `blake3_hash()` |
| Domain separation | ADR-0005 structured SMT leaves, legacy binary-Merkle node domains, and signing/anchor domains prevent cross-context collisions | [`crates/olympus-crypto/src/lib.rs`](../crates/olympus-crypto/src/lib.rs) — `leaf_hash`, `NODE_PREFIX`, `EMPTY_LEAF_PREFIX`; [`src-tauri/src/anchoring/mod.rs`](../src-tauri/src/anchoring/mod.rs) — checkpoint anchor domain; [`src-tauri/src/api/middleware/auth.rs`](../src-tauri/src/api/middleware/auth.rs) — API-key derivation domain |
| Merkle commitment | Single root commits all document parts; inclusion proof verifiable offline | [`crates/olympus-crypto/src/smt.rs`](../crates/olympus-crypto/src/smt.rs) — SMT insert / inclusion proof; [`src-tauri/src/api/ledger/read.rs`](../src-tauri/src/api/ledger/read.rs) — proof endpoints |
| Canonicalization | Deterministic byte sequence from any semantically equivalent input. For the combined ZK claim, a fixed-image RISC Zero guest runs this exact Rust implementation and authenticates a one-section journal that binds the private source commitment to the canonical digest. | [`crates/olympus-crypto/src/canonical.rs`](../crates/olympus-crypto/src/canonical.rs) — `canonicalize_bytes()`, `canonicalize_str()`; [`crates/olympus-crypto/src/canonical_proof.rs`](../crates/olympus-crypto/src/canonical_proof.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`docs/adr/ADR-0040-risc-zero-canonicalization-receipts.md`](adr/ADR-0040-risc-zero-canonicalization-receipts.md) |
| Cross-language test vectors | Canonicalization hash parity verified in Rust and JS | [`verifiers/test_vectors/canonicalizer_vectors.tsv`](../verifiers/test_vectors/canonicalizer_vectors.tsv); [`verifiers/rust/`](../verifiers/rust/); [`verifiers/javascript/`](../verifiers/javascript/) |

### T2 — Retroactive Deletion or Reordering

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Per-record content binding | `ledger_entry_hash = BLAKE3("OLY:LEDGER_ENTRY:V2" \|\| lp(shard_id) \|\| lp(record_id) \|\| lp(record_type) \|\| be64(version) \|\| lp(content_hash) \|\| lp(proof_id))` where `lp(x)` is a 4-byte big-endian length prefix — a stable digest that pins each record to its full location (shard/record/version) and identity (content + proof id), not to a predecessor. The V1 form bound only `content_hash` + `proof_id` joined with raw `\|` separators (injection-ambiguous and blind to shard/record); see audit finding 7. | [`src-tauri/src/api/ingest/files/route.rs`](../src-tauri/src/api/ingest/files/route.rs) — `ledger_entry_hash` construction |
| SMT-root commitment | Every ingest updates the sparse Merkle tree in-place; the resulting `ledger_root` is what gets signed into a checkpoint, so any removal/reorder produces a root that won't match a previously-anchored checkpoint. Persistent SMT writers serialize via `acquire_write_lock` (audit H-4 — `pg_advisory_lock` on Postgres, `tokio::Mutex` on Mem backends) so concurrent batches cannot race on the read-modify-write. ADR-0022 lazy deep-node storage (PRs #1172/#1175/#1176, migration 0044) persists only nodes at depth ≤ 72 and recomputes deeper nodes on read from the leaf canopy; roots and proofs are byte-identical to the in-memory parity oracle (`olympus_crypto::smt::SparseMerkleTree`). | [`crates/olympus-crypto/src/smt.rs`](../crates/olympus-crypto/src/smt.rs) — `update(key, value_hash, parser_id, canonical_parser_version)` recomputes internal nodes; [`src-tauri/src/smt/tree.rs`](../src-tauri/src/smt/tree.rs) — `LAZY_DEPTH`, `CANOPY_RECOMPUTE_CAP`, write-lock + cache-refresh sequence; [`src-tauri/src/federation/checkpoint.rs`](../src-tauri/src/federation/checkpoint.rs) — checkpoint binds `ledger_root` + `tree_size` |
| Narrow-scope mutations only | DB schema does not allow arbitrary updates: <ul><li>`ingest_records` permits only one-shot attach of `zk_bundle` (retired by ADR-0045: nothing writes it, and step 7 drops the column) and bounded snapshot-column writes.</li><li>`peer_checkpoints` is mutated only to flag equivocation; peer removal is a soft delete and the checkpoint FK is `ON DELETE RESTRICT`, preserving evidence.</li><li>An OTS row has one monotonic `pending` → `upgraded` transition. The merged receipt must contain a structurally reachable Bitcoin attestation, but metadata remains `bitcoin_attestation_verified=false` and `verified_at=NULL` pending independent chain verification.</li><li>v2 `own_checkpoints` are INSERT-only; migration 0053 puts all newly emitted states under a timestamp-independent partial unique index while preserving historical duplicate rows as evidence.</li></ul>There is no application path that overwrites the cryptographic identity of a checkpoint after insert. | [`migrations/0053_adversarial_audit_hardening.sql`](../migrations/0053_adversarial_audit_hardening.sql); [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`src-tauri/src/anchoring/store.rs`](../src-tauri/src/anchoring/store.rs); [`src-tauri/src/federation/equivocation.rs`](../src-tauri/src/federation/equivocation.rs); [`docs/court-evidence.md` §6](court-evidence.md#6-chain-of-custody--typical-operator-practice) |
| Snapshot consistency + SMT root across federation peers | Wire v7 gossips format-3 checkpoints, each shard-scoped with an authenticated `shard_id`; it never advertises one shard snapshot as a global ledger root. The one SLH-DSA signature binds shard, snapshot root, tree size and claimed timestamp, the append transition from `prior_root`, and the shard's SMT root. A checkpoint is `anchored_accepted` only if it extends the operator-pinned anchor under a verifying consistency proof (ADR-0049: frontier+suffix cover, envelope `{prior_size, nodes, digest}`, `prior_root` supplied by the verifier's pin, digest recomputed) or the contiguous append witness; everything else quarantines labelled or is proven equivocation, and only anchored rows anchor, cosign, or serve as latest. Wire v6 and older are refused by name (hard cutover, no dual-accept downgrade window). Checkpoint quorum (ADR-0051) is a witness layer on this acceptance, never a substitute anchor: approvals are capped (`2 ≤ M ≤ N ≤ 16`, over-roster refused pre-verify, one attempt per member), anchored satisfaction requires an explicit trusted-witness set with the origin and a counted non-origin trusted witness (a grafted roster counts but never anchors), cosign responders refuse unknown roster members and lowered thresholds, evidence mode never gates acceptance, and required mode quarantines consistency-anchored checkpoints as `quarantined_pending_witness` until anchored-satisfied — invalid or withheld approvals are delay, never equivocation. Only anchored plus witness-satisfied earns `VALID_WITNESSED`, naming both anchors; unanchored stays UNANCHORED however many witnesses sign. **Residual (D6):** snapshot consistency proves the snapshot tree extends the anchored tree; it does not prove the SMT append-only. The checkpoint binds both roots at one size, so SMT history rewriting *between* checkpoints that lands on the signed SMT root at checkpoint time is not excluded by consistency proofs and remains a stated residual for v1. Likewise a fork shown to a fresh verifier before that verifier's anchor is not stopped: the claim is anchored extension, never unanchored append-only. `signed_at` is claimed time and never orders acceptance. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs); [`src-tauri/src/federation/equivocation.rs`](../src-tauri/src/federation/equivocation.rs); [`docs/adr/ADR-0049-snapshot-consistency-proofs.md`](adr/ADR-0049-snapshot-consistency-proofs.md) |

### T3 — Forged Audit Proofs

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| SLH-DSA checkpoint signing | Each checkpoint is signed once with the persistent checkpoint SLH-DSA-SHA2-256s key over `OLY:CHECKPOINT:PQ:V1`: the key ID and three BLAKE3 digests (`OLY:SNAP:ROOT:V3`, `OLY:SNAPSHOT:PERSIST:V2`, `OLY:SMT:ROOT:V2`) binding shard, root, height, timestamp, prior root and SMT root. The row is verified before it is inserted. The external anchor `OLY:CHECKPOINT_ANCHOR:V3` binds that message and the signature with a length prefix. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`crates/olympus-crypto/src/checkpoint_v6.rs`](../crates/olympus-crypto/src/checkpoint_v6.rs) — `sign_checkpoint`, `anchor_hash` |
| Ed25519 sign-on-persist of `anchor_hash` | The 32-byte `anchor_hash` (BLAKE3 domain digest above) is additionally signed with the operator's Ed25519 ingest key at the moment the `own_checkpoints` row is written (PR [#1168](https://github.com/OlympusLedgerOrg/Olympus/pull/1168) + migration 0042). Pinned at emission so a re-exported bundle is byte-identical to the original. Signing key resolved with the same precedence the Rekor path uses: dedicated `OLYMPUS_ANCHOR_SIGN_KEY` → fallback `OLYMPUS_INGEST_SIGNING_KEY`. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs) — `sign_anchor_hash_ed25519()`, `resolve_ed25519_signing_key()` |
| Federation peer signature verification | A peer's checkpoint is stored only if it verifies under the SLH-DSA key pinned on that peer's row at registration (`peer_nodes.pq_public_key_hex`), in canonical encodings, with the append path checked. Every checkpoint is verified first; an exact statement already stored as verified then reuses its row instead of being stored twice. Equivocation locks, indexes and blocking key on the signer's key ID, shard, root, prior root and SMT root, so a replacement UUID cannot hide a fork. Co-signatures (`OLY:CHECKPOINT:QUORUM:V3`) are given only for a checkpoint already stored as verified from that signer, equal in every signed field and not flagged. | [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs); [`src-tauri/src/federation/checkpoint_cosign.rs`](../src-tauri/src/federation/checkpoint_cosign.rs); [`migrations/0070_federation_wire_v5.sql`](../migrations/0070_federation_wire_v5.sql) |
| Canonicalization-to-inclusion composition | `canonicalization_receipt_inclusion` (ADR-0045 step 5) verifies a RISC Zero receipt against the fixed Olympus guest image, validates the one-section journal and expected source commitment, verifies a stored format-3 checkpoint's SLH-DSA signature, which covers the shard's SMT root, under a pinned (or this node's own) checkpoint key, folds a BLAKE3 SMT existence proof to that signed shard root, and requires the leaf's `value_hash` to equal the journal's `canonical_digest`. Ingest canonicalizes declared JSON before committing it, which is what makes that equation hold. No Groth16 proof participates; every `unified_*` identifier answers `410`. | [`src-tauri/src/api/zk/mod.rs`](../src-tauri/src/api/zk/mod.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`docs/adr/ADR-0040-risc-zero-canonicalization-receipts.md`](adr/ADR-0040-risc-zero-canonicalization-receipts.md); [`docs/adr/ADR-0045-leave-groth16.md`](adr/ADR-0045-leave-groth16.md) |
| Ed25519 signing on the Rekor anchor path | Two distinct guarantees, deliberately not conflated. **Log authenticity:** the signed entry timestamp is verified with ECDSA P-256 at submission against the log key resolved from the vendored Sigstore trust root by the entry's own `logID`, validated at its `integratedTime` (`OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` overrides for a private Rekor) — this proves *Rekor* countersigned the entry, and nothing about who submitted it (audit M-A2). **Operator attribution:** the entry payload is additionally signed with the operator's Ed25519 key, but the SET check does not inspect that signature, and Olympus ships no binding from that public key to an operator identity. Attribution therefore requires a verifier to check the embedded Ed25519 signature independently *and* to obtain the operator's public key through a trusted channel. | [`src-tauri/src/anchoring/rekor.rs`](../src-tauri/src/anchoring/rekor.rs) |
| RFC 3161 timestamp token | Domain-separated BLAKE3 checkpoint digest submitted to the TSA. Receipt acceptance requires the exact nonce and `TSTInfo.messageImprint`, a valid CMS signature, an ESS signer-certificate binding (including `issuerSerial` when present), and a signer chain trusted for the time-stamping purpose at token `genTime`. Windows requires operator-reviewed roots from `OLYMPUS_ANCHOR_RFC3161_TRUST_ROOTS` and never promotes certificates from the current-user ROOT store; Unix also uses its system trust paths. SHA-256 OID `AlgorithmIdentifier` parameters must be absent or canonical DER NULL (`05 00`); invalid receipts are refused before storage. | [`src-tauri/src/anchoring/rfc3161.rs`](../src-tauri/src/anchoring/rfc3161.rs); [`src-tauri/src/anchoring/tstinfo.rs`](../src-tauri/src/anchoring/tstinfo.rs) |
| OpenTimestamps upgrade | A bounded Timestamp AST parser derives the pending commitment from the original anchored hash, parses the calendar response as a commitment-rooted subtree, requires a Bitcoin attestation, merges it into the original tree, and reparses the persisted bytes. Pending rows are claimed with cross-process leases and rotate through bounded exponential backoff, so the same oldest batch cannot starve later receipts. The node records the claimed height/root but deliberately leaves `bitcoin_attestation_verified=false` and `verified_at=NULL`; a tag supplied by a calendar is not Bitcoin consensus verification. | [`src-tauri/src/anchoring/ots_tree.rs`](../src-tauri/src/anchoring/ots_tree.rs); [`src-tauri/src/anchoring/ots.rs`](../src-tauri/src/anchoring/ots.rs); [`src-tauri/src/anchoring/store.rs`](../src-tauri/src/anchoring/store.rs); [`migrations/0052_harden_anchor_retry_state.sql`](../migrations/0052_harden_anchor_retry_state.sql) |
| Anchor cron actually runs (PR #1165) | Before PR #1165 the anchor cron read a never-written BLAKE3 column from `ingest_records` and was silently inert — the `anchor_receipts` table stayed empty under any operator configuration. PR #1165 introduced `own_checkpoints` as the canonical producer; the cron now ticks once per `OLYMPUS_ANCHOR_INTERVAL_SECS`, checkpoints every shard whose BLAKE3 snapshot tree outgrew its newest checkpoint (one SLH-DSA signature; bundle v9 carries no Ed25519 leg), inserts a row, then calls the RFC 3161 / Rekor / OTS backends for each configured URL. Migration 0052 suppresses known duplicates by `(kind, hash, target)` and provides at-least-once retry semantics, with a lease before network I/O and bounded retry after failure. If a remote accepts a submission but the local process cannot durably record that outcome, a later retry may re-submit it. **Anchoring is opt-in per backend:** zero URLs configured = producer-only mode (rows in `own_checkpoints`, none in `anchor_receipts`). | [`src-tauri/src/anchoring/cron.rs`](../src-tauri/src/anchoring/cron.rs); [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`src-tauri/src/anchoring/store.rs`](../src-tauri/src/anchoring/store.rs); [`migrations/0052_harden_anchor_retry_state.sql`](../migrations/0052_harden_anchor_retry_state.sql); [`docs/court-evidence.md` §1.1](court-evidence.md#11-what-the-v09-binary-actually-enforces-online) |
| Independent court-side verification | The standalone Rust verifier has no Groth16 path (ADR-0045 step 6 deleted `olympus-verifier verify`); it repeats the complete canonicalization composite (`olympus-verifier verify-canonicalization`): the fixed-image RISC Zero receipt, journal and source commitment, then the format-3 checkpoint's SLH-DSA signature under a checkpoint key the relying party pins (`--pq-public-key`), the BLAKE3 SMT fold to the signed shard root, and `value_hash == canonical_digest`. The offline verifier cannot check key-validity windows, so the relying party pins the key in force at the checkpoint. The JS/Rust/Python checkpoint-bundle verifiers check bundle v9: VALID (exit 0) only with a pinned key and pinned anchor exactly matching the carried anchor, UNANCHORED (exit 3) for no pin, no proof, or a superseded v8/v7/v6 bundle, INVALID (exit 1) with a reason code otherwise; `signed_at` is labelled claimed-time in every verdict. See [`docs/court-evidence.md` §3](court-evidence.md#3-independent-verification--minimal-commands) for the operator runbook. | [`verifiers/rust/src/canonicalization.rs`](../verifiers/rust/src/canonicalization.rs); [`verifiers/rust/src/bin/verify.rs`](../verifiers/rust/src/bin/verify.rs); [`verifiers/javascript/verify.js`](../verifiers/javascript/verify.js) |
| Production ceremony enforcement (retired) | Moot since ADR-0045 step 6: nothing loads a Groth16 proving or verifying key, so production startup no longer verifies ceremony manifests or reads `OLYMPUS_CEREMONY_TRUSTED_CONTRIBUTORS_JSON`. The authenticated-contributor, coordinator/self-attestation and dev-ceremony gates were removed with the code they protected; no evidence path depends on a trusted setup. | [`docs/adr/ADR-0045-leave-groth16.md`](adr/ADR-0045-leave-groth16.md) |
| Bootstrap secrets handling | The initial system API key is surfaced once via the in-app `InitialSecretsModal` (the sole sanctioned channel) and zeroized after handoff. There is no Baby Jubjub authority key to surface (migration `0082`); `OLYMPUS_BJJ_AUTHORITY_KEY` is retired and ignored with a warning. No `eprintln!` / `tracing::*` of raw secrets anywhere in `src-tauri/src/` (audit C-1 / PR [#1161](https://github.com/OlympusLedgerOrg/Olympus/pull/1161)). Frontend stores secrets in JS module-level variables only — not localStorage / sessionStorage. | [`src-tauri/src/bootstrap.rs`](../src-tauri/src/bootstrap.rs); [`src-tauri/src/commands/secrets.rs`](../src-tauri/src/commands/secrets.rs) — `take_initial_secrets`; [`app/public-ui/src/components/InitialSecretsModal.tsx`](../app/public-ui/src/components/InitialSecretsModal.tsx) |
| Dual-root / snapshot binding | File commits append each record to the shard's BLAKE3 snapshot tree (ADR-0048 step 4); legacy `merkle_root` / `poseidon_root` fields are compatibility aliases when surfaced. A record's snapshot path and the parser-bound BLAKE3 SMT proof are each verified as plain paths under roots that one format-3 checkpoint signature covers; the unified Groth16 circuit that once tied them together is retired (`410`). The SMT leaf hash itself binds `shard_id`, `key`, `value_hash`, `parser_id`, `canonical_parser_version`, and `model_hash`; it does **not** include the compatibility `poseidon_root` column. | [`src-tauri/src/api/ingest/files/snapshot.rs`](../src-tauri/src/api/ingest/files/snapshot.rs) — snapshot append; [`src-tauri/src/api/monitor/proof_blake3.rs`](../src-tauri/src/api/monitor/proof_blake3.rs) — BLAKE3 SMT membership under the signed shard root |

### T4 — Over-Redaction or Secret Redaction

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Redaction commitment | Document parts are committed as hiding leaves and folded into a signed-Merkle redaction root before any release decision | [`src-tauri/src/zk/segment.rs`](../src-tauri/src/zk/segment.rs); [`crates/olympus-crypto/src/redaction_v4.rs`](../crates/olympus-crypto/src/redaction_v4.rs) |
| Redaction proof binding | The V5 verifier (`verify_bundle_v5`, ADR-0048 step 5), called with `verify_fold = true`, deterministically replays the redacted artifact, derives offsets/labels from the artifact, recomputes revealed leaves, checks destroyed redacted spans and folds to `original_root`; with `verify_fold = false` it skips the replay and fold. In both modes it checks the segment table and verifies the issuer's SLH-DSA-SHA2-256s signature over the segment table against a pinned redaction issuer key | [`verifiers/rust/src/redaction.rs`](../verifiers/rust/src/redaction.rs); [`verifiers/javascript/test_redaction.js`](../verifiers/javascript/test_redaction.js); [`docs/adr/ADR-0048-post-quantum-archival-suite.md`](adr/ADR-0048-post-quantum-archival-suite.md) |
| Semantic equivalence | Canonicalization ensures whitespace / formatting changes do not mask content changes | [`crates/olympus-crypto/src/canonical.rs`](../crates/olympus-crypto/src/canonical.rs) — JCS/RFC 8785 structure plus NFC normalization of keys and string values, and exact-decimal numbers (not ECMAScript doubles); the module header lists the full rule set |

> **Verifier note:** selective-disclosure verification requires both ADR-0030
> artifact replay and the CD-HS-ST inclusion proof. The signed-Merkle replay
> proves the redacted artifact folds to `original_root`; the surrounding SMT
> inclusion proof binds that root to the
> document identity and ledger sequence. See
> [`docs/audits/archive/SECURITY_AUDIT_REPORT_V5.md`](audits/archive/SECURITY_AUDIT_REPORT_V5.md).

#### T4a — Binding the canonical content to the ledger

The Groth16 dual-root design this section used to describe (a Poseidon root
as circuit input beside the BLAKE3 commitment, tied together by the
`unified_*` circuits) is retired: ADR-0045 removed Groth16, and ADR-0048
step 4 replaced the Poseidon snapshot tree with BLAKE3. Every `unified_*`
identifier answers `410`. Two plain bindings remain, each a path under a
root that a format-3 checkpoint's one SLH-DSA signature covers:

1. **Record existence.** A record's snapshot leaf is
   `BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))`, so
   the path from `GET /monitor/proof/{content_hash}` binds the record's
   content hash, and its redaction or chunk root, to an index under the
   signed `snapshot_root`.
2. **Canonical content.** `canonicalization_receipt_inclusion` requires the
   RISC Zero receipt's `canonical_digest` to equal the `value_hash` of the
   SMT leaf it proves under the signed SMT root. Ingest commits the
   canonical form of declared JSON, which is what makes that equation hold.

**Root-swap attack.** A prover who pairs a valid receipt for document _D′_
with an inclusion proof for document _D_ fails step 2's equality, because the
two digests differ. A prover who presents a path under a root no checkpoint
signed fails the signature check. Neither binding needs a second hash
function, so there is no cross-hash link to forge.

**Verification steps a verifier MUST perform:** verify the checkpoint's
SLH-DSA signature under an independently pinned key, fold the path to the
signed root it names, and, for canonical content, check the receipt and the
digest equality. `docs/court-evidence.md` §3 gives the commands.

**Implementation evidence:**
- [`src-tauri/src/api/ingest/files/snapshot.rs`](../src-tauri/src/api/ingest/files/snapshot.rs) —
  appends each record to the shard's BLAKE3 snapshot tree after server-side
  file hashing; the next checkpoint signs the root.
- [`crates/olympus-crypto/src/checkpoint_v6.rs`](../crates/olympus-crypto/src/checkpoint_v6.rs) —
  `verify_record`, and the three digests the checkpoint signature covers.
- [`src-tauri/src/api/redaction/`](../src-tauri/src/api/redaction/) —
  V5 SLH-DSA-signed redaction bundles and manifest-backed redaction transforms.

### T5 — Infrastructure / Operational Attacks

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| DB connection resilience and least privilege | pg_embed embedded PostgreSQL; external mode uses a neutral owner and the exclusive form of a database-scoped lifecycle lock to revoke runtime login, prove session/prepared-transaction quiescence, harden before/after migration, verify a closed semantic catalog and arbitrary grantees, and restore runtime access last. A gap-free handoff leaves every physical runtime connection holding the shared form, blocking a competing starter before mutation. TLS hostname verification, value-blind errors, and lock/identity/owner/path/ACL/catalog re-attestation apply to every runtime checkout. | [`src-tauri/src/db/`](../src-tauri/src/db/) — `embedded::init_embedded()`, `external::connect_external()`; [`docs/external-postgresql-roles.md`](external-postgresql-roles.md) |
| Supply-chain integrity | SBOM (CycloneDX) + `cargo audit` on every CI run | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) — `supply-chain` job |
| Static security analysis | `cargo clippy -D warnings` + CodeQL across all first-party Rust code | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) — `lint` job; [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml) |
| CodeQL extended queries | Semantic vulnerability patterns detected in CI | [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml) |
| DoS hardening (inbound) | Axum request timeouts, CORS narrowing, streaming body caps, per-IP rate limiting via `governor`, loopback-only `Host` header enforcement | [`src-tauri/src/server/mod.rs`](../src-tauri/src/server/mod.rs); [`src-tauri/src/api/middleware/auth.rs`](../src-tauri/src/api/middleware/auth.rs) |
| DoS hardening (outbound — anchoring backends) | Successful receipt bodies have a 10 MiB streamed cap; non-success diagnostic bodies stop at 8 KiB; the shared `reqwest::Client` also has a wall-clock timeout. No anchoring path uses unbounded `.text()` or `.bytes()` buffering. | [`src-tauri/src/anchoring/http_limits.rs`](../src-tauri/src/anchoring/http_limits.rs); [`src-tauri/src/anchoring/rfc3161.rs`](../src-tauri/src/anchoring/rfc3161.rs); [`src-tauri/src/anchoring/rekor.rs`](../src-tauri/src/anchoring/rekor.rs); [`src-tauri/src/anchoring/ots.rs`](../src-tauri/src/anchoring/ots.rs) |
| Canonicalization zkVM exhaustion | Source and canonical output are each capped at 1 MiB, every execution is capped at 2^30 user cycles, and local proving uses a single-permit queue. The committed eight-shape cycle report peaks at 721,647,383 user cycles, leaving roughly 32.8% of the enforced ceiling unused. | [`crates/olympus-crypto/src/canonical_proof.rs`](../crates/olympus-crypto/src/canonical_proof.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`src-tauri/src/api/zk/mod.rs`](../src-tauri/src/api/zk/mod.rs); [`proofs/zkvm/canonicalization/cycle-report.json`](../proofs/zkvm/canonicalization/cycle-report.json) |
| Concurrent SMT writer safety (audit H-4) | Persistent SMT writers serialize via `acquire_write_lock` (Postgres `pg_advisory_lock` / `tokio::Mutex`). The lock is held across the read-modify-write in `update_batch`, and the in-memory hot cache is refreshed inside the locked section — preventing stale-cache stomp. | [`src-tauri/src/smt/tree.rs`](../src-tauri/src/smt/tree.rs) — `update_batch`, `acquire_write_lock`, `load_hot` |
| Standalone verifier resource exhaustion | The Groth16 path GRV-1 bounded (`MAX_N_PUBLIC` on vkey `nPublic` and public signals) is deleted (ADR-0045 step 6). `verify-canonicalization` bounds its inputs instead: it reads the receipt file up to the maximum base64-encoded receipt size and the SMT evidence file up to 1 MiB, through a bounded reader, before parsing either. | [`verifiers/rust/src/bin/verify.rs`](../verifiers/rust/src/bin/verify.rs) |
| SBT replay race (audit H-3 / PR #1163) | `key_credentials.commit_id` has a UNIQUE constraint (migration 0040); the issue path uses `INSERT … ON CONFLICT (commit_id) DO NOTHING RETURNING id` with an idempotent loser path that returns the canonical row. Concurrent issuance over the same `(holder, type, ...)` tuple resolves to a single canonical credential. | [`migrations/0040_key_credentials_commit_id_unique.sql`](../migrations/0040_key_credentials_commit_id_unique.sql); [`src-tauri/src/api/credentials/mod.rs`](../src-tauri/src/api/credentials/mod.rs) — `issue_credential` |

---

## Summary

Olympus is a **tamper-evident audit trail** for sensitive records.  It cannot
prevent a bad actor from withholding documents, but alteration or deletion of a
committed document is detectable — by an independent verifier who asks, is
answered, and holds the original commitment hash. It is not detectable by
default, and never by peers: federation exchanges checkpoints, not records
(ADR-0031 §3.3).

Checkpoint claims are anchored claims. A consistency proof shows a later
snapshot tree extends the verifier's pinned anchor; it does not show that
history was never forked before that anchor, it does not prove the SMT
append-only between checkpoints (the D6 residual above), and a verdict
without a named anchor is UNANCHORED, never VALID. Witness quorum
(ADR-0051) attests that M pinned operators saw a statement; it does not
make an unanchored statement anchored, and only the conjunction is
`VALID_WITNESSED`. Timestamps inside
signed statements are claimed time unless an external anchor (Bitcoin /
transparency log / accredited timestamping, when configured) binds them.
