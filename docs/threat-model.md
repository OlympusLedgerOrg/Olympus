# Olympus Threat Model

*A plain-English summary for auditors, policymakers, and grant committees.*

> **Last checked against the code:** 2026-12-24, `main` at `9179ba9`. If this
> document and the code disagree, the code is right and this is a bug: please
> report it.

> **v0.10 court-readiness statement — read this before the mitigation
> tables.** Olympus v0.10 no longer depends on a trusted setup: ADR-0045
> retired Groth16, and ADR-0048 replaced Baby Jubjub/Poseidon/Pedersen
> evidence with BLAKE3 + SLH-DSA. The red-team fixes
> formerly tracked as OTS-1, OTS-2, GRV-1, and CKPT-1 are implemented
> in the current tree. See
> [`docs/reference/court-evidence.md` §0](reference/court-evidence.md#0-v010-court-readiness-statement--read-this-first)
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
| **The operator** | Run a genuine node with genuine keys, but rewrite, hide or misstate history, or show different histories to different people. |
| **Database or server administrator** | Directly modify stored records in a way that bypasses application-level controls. |
| **Malicious document submitter** | Submit a forged or altered document and claim it is the authentic original, or a crafted file that attacks the parser. |
| **Low-privilege API key holder** | Gain extra scopes, write to someone else's shard, or replay another user's request. |
| **Reader of a redacted document** | Recover the hidden text from the released file or from its commitments. |
| **Malicious web page or local process** | Use the operator's browser or machine to reach the local API. |
| **Malicious federation peer or timestamping service** | Get a false checkpoint, approval or receipt accepted, hide a fork, or exhaust the node. |
| **Malicious contributor or dependency** | Get unreviewed code into a release, or steal release credentials. |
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
  canonicalization receipt carries its own proof-system assumptions.
  The Ed25519-signed redaction V4 bundle is retired, and no verifier
  accepts it.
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
(BLAKE3).  For most files the hash covers the exact bytes.  For an upload
declared as JSON it covers the canonical form, so changes that do not alter the
meaning, such as spacing or key order, do not change it.  Any other change gives
a completely different hash, so an edit is detectable by anyone who saved the
original hash.

### 2. Retroactive Deletion or Reordering of Records
Records are appended, in order, to one Merkle tree per shard.  Each signed
checkpoint commits to that tree's root and size and to the root of the previous
checkpoint.  Removing, changing or reordering an earlier record changes the root,
so the result no longer matches a checkpoint that someone kept.  Detection
depends on that: a person who holds no earlier checkpoint, or no anchor, has
nothing to compare with.

### 3. Forged Audit Proofs
Each checkpoint is signed with the operator's persistent checkpoint key under
SLH-DSA-SHA2-256s.  A signed checkpoint commits to the shard's BLAKE3 snapshot
root (every record so far, in order), the append step from the previous root,
and the shard's SMT root.  A verifier can check the signature independently
against the operator's published checkpoint public key and confirm that a record
is in the tree the operator signed.  To confirm that later checkpoints only added
records, the verifier also needs a pinned earlier checkpoint (an anchor) and a
consistency proof.

### 4. Over-Redaction or Secret Redaction
When a document in a supported format is released with portions redacted, Olympus can prove
that the redacted version is derived from the same original that was committed
before the redaction request arrived.  This prevents retroactive
changing of what was in the document before redacting it.

---

## How Does the Protocol Offer This Protection?

```
Document → Canonicalize → Hash → Merkle Tree → Signed Checkpoint → Root-Committed Ledger
```

1. **Canonicalization** — An upload declared as JSON is converted to one
   reproducible byte sequence, so two JSON documents with the same meaning get
   the same fingerprint.  Every other file is committed exactly as uploaded.

2. **Hashing** — A BLAKE3 cryptographic hash is computed.  It cannot be reversed
   to recover the document, but anyone who can guess the exact content can
   confirm the guess.

3. **Merkle Commitment** — Each record is added to two trees: an append-only
   snapshot tree, which fixes the order, and a sparse Merkle tree, which can also
   prove that a record is absent.  An "inclusion proof" shows that one record is
   in the tree by revealing only hashes of the others.

4. **Signed Checkpoint** — At each interval, the node signs one statement for
   every shard that has grown, using the operator's checkpoint key under
   SLH-DSA-SHA2-256s.  It covers both roots, the tree size, the time and the
   previous root.  Until then a new record is reported as pending.

5. **External Evidence (optional)** — If the operator configures it, a digest of
   the checkpoint and its signature is sent to an RFC 3161 timestamping service
   or to OpenTimestamps.  Submission to Sigstore Rekor is currently disabled.

---

## What Olympus Does NOT Protect Against

- **Key compromise** — If the checkpoint key is stolen, an attacker can sign
  false checkpoints.  The protocol does not prevent that; see
  [key-rotation.md](guides/key-rotation.md) and
  [incident-response.md](guides/incident-response.md).
- **In-band key revocation** — Credentials can be revoked in-band.  Signing keys
  cannot: v0.10 has no way to tell outside verifiers that a published Ed25519 or
  checkpoint SLH-DSA key is compromised, so its signatures still verify for anyone
  who keeps trusting it.  A node that has adopted an ADR-0041 trust list stops
  trusting a key that the next list leaves out, but that covers only parties using
  the list.  Everyone else needs an out-of-band notice.  See
  [`docs/reference/court-evidence.md` §6.1](reference/court-evidence.md#61-bundle-byte-identity-and-checkpoint-key-rotation).
  An in-band mechanism is a **v1.0 roadmap item**.
- **Trusted setup** — retired, not pending: ADR-0045 removed Groth16 and
  its ceremony keys/scripts, so no proof Olympus serves or checks needs
  a trusted setup. See [`docs/reference/court-evidence.md` §0 + §5](reference/court-evidence.md#0-v010-court-readiness-statement--read-this-first).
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
  nothing obliges an answer, these routes do not bind a response to a challenge or an
  answer time, and peers never learn of it.
  `POST /federation/persistence-challenge` (ADR-0031 §4) narrows this for someone
  who already knows a record's content hash and shard: the node signs its answer
  over the caller's fresh nonce and its latest checkpoint. It is served only by
  builds with the `federation` feature. It does not make a node answer, and peers
  still do not see the omission.
- **Content confidentiality** — Olympus does not encrypt documents.  Access
  controls are a separate concern. Canonicalization receipts reveal lengths and
  deterministic BLAKE3 commitments; those commitments are binding, not hiding,
  so predictable source content remains vulnerable to offline guessing.
- **Redaction beyond what was selected** — Olympus hides the parts the operator
  selects.  It looks for some leftover copies of the hidden text and warns, but it
  cannot find every copy, paraphrase or clue, and it cannot recall an earlier
  unredacted release.
- **A compromised operator machine** — Someone who controls the operating system
  account that runs Olympus can read its keys and memory and change what it does.
- **Post-quantum guarantees** — v0.10 does not claim to be post-quantum.
  Hash-based integrity is weakened to roughly 85-bit quantum collision
  resistance (not 128-bit), and the remaining Ed25519 uses, the external
  timestamp signatures and the Tor transport are not post-quantum.  See
  [The Quantum Adversary](#the-quantum-adversary) and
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
| Domain separation | ADR-0005 structured SMT leaves, legacy binary-Merkle node domains, and signing/anchor domains prevent cross-context collisions | [`crates/olympus-crypto/src/lib.rs`](../crates/olympus-crypto/src/lib.rs) — `leaf_hash`, `NODE_PREFIX`, `EMPTY_LEAF_PREFIX`; [`src-tauri/src/anchoring/mod.rs`](../src-tauri/src/anchoring/mod.rs) — anchoring; [`crates/olympus-crypto/src/checkpoint_v6.rs`](../crates/olympus-crypto/src/checkpoint_v6.rs) — checkpoint and anchor domains; [`crates/olympus-crypto/src/snapshot_tree.rs`](../crates/olympus-crypto/src/snapshot_tree.rs) — snapshot-tree domains |
| Merkle commitment | The snapshot tree and the sparse Merkle tree each commit every record in a shard to one root; proofs are verifiable offline | [`crates/olympus-crypto/src/smt.rs`](../crates/olympus-crypto/src/smt.rs) — SMT insert / inclusion proof; [`crates/olympus-crypto/src/snapshot_tree.rs`](../crates/olympus-crypto/src/snapshot_tree.rs) — ordered paths; [`src-tauri/src/api/monitor/`](../src-tauri/src/api/monitor/) — proof endpoints |
| Canonicalization | Applied to uploads declared as JSON: equivalent inputs give one byte sequence, and declared JSON that does not canonicalize is refused. For the combined ZK claim, a fixed-image RISC Zero guest runs this exact Rust implementation and authenticates a one-section journal that binds the private source commitment to the canonical digest. | [`crates/olympus-crypto/src/canonical.rs`](../crates/olympus-crypto/src/canonical.rs) — `canonicalize_bytes()`, `canonicalize_str()`; [`crates/olympus-crypto/src/canonical_proof.rs`](../crates/olympus-crypto/src/canonical_proof.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`docs/adr/ADR-0040-risc-zero-canonicalization-receipts.md`](adr/ADR-0040-risc-zero-canonicalization-receipts.md) |
| Cross-language test vectors | Canonicalization hash parity verified in Rust and JS | [`verifiers/test_vectors/canonicalizer_vectors.tsv`](../verifiers/test_vectors/canonicalizer_vectors.tsv); [`verifiers/rust/`](../verifiers/rust/); [`verifiers/javascript/`](../verifiers/javascript/) |

### T2 — Retroactive Deletion or Reordering

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Per-record content binding | `ledger_entry_hash` is a BLAKE3 hash under `OLY:LEDGER_ENTRY:V3` over the length-prefixed shard, record ID, record type, version, content hash and proof ID, plus the tagged optional `original_hash` and canonicalization label. It pins a record to its location, identity and provenance labels, not to a predecessor: order comes from the snapshot tree. V2 left out the provenance labels, and V1 joined fields with ambiguous separators. | [`src-tauri/src/api/ingest/files/route.rs`](../src-tauri/src/api/ingest/files/route.rs) — `ledger_entry_hash` |
| Tree roots under one signature | Ingest appends each record to the shard's snapshot tree and adds its leaf to the sparse Merkle tree. The next checkpoint signs the shard's snapshot root and its SMT subtree root together. Before signing, the node rebuilds the tree from the stored rows, refuses a mismatch, and checks that earlier records still match the newest verified checkpoint. SMT writers are serialized by `begin_write` (`pg_advisory_xact_lock` on PostgreSQL, `BEGIN IMMEDIATE` on SQLite). Nodes deeper than 96 levels are recomputed when read (ADR-0022 Amendment 1; 72 before migration `0086`), with tests holding roots and proofs equal to the in-memory reference tree. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs) — `ensure_prior_checkpoint_continuity`; [`src-tauri/src/smt/backend.rs`](../src-tauri/src/smt/backend.rs) — `begin_write`; [`src-tauri/src/smt/tree.rs`](../src-tauri/src/smt/tree.rs) — `LAZY_DEPTH`, `CANOPY_RECOMPUTE_CAP` |
| Insert-only storage | The application has no path that rewrites or deletes a ledger record, and a different value for an existing key is refused. Database triggers back this up: <ul><li>`smt_leaves` and `own_checkpoints` refuse every update and delete.</li><li>`ingest_records` allows only one-way completion of its snapshot fields and commit flags.</li><li>`anchor_receipts` evidence cannot change; an OpenTimestamps upgrade adds a new row. Only retry bookkeeping is mutable.</li></ul>`peer_checkpoints` rows do change, but only in acceptance status, the equivocation flag, anchor details and the stored witness approvals. Removing a peer keeps its evidence. **Limit:** a database superuser can disable triggers, so these stop accidents and restricted accounts. Against a superuser, protection comes from checkpoints that other people hold. | [`migrations/0083_ledger_insert_only.sql`](../migrations/0083_ledger_insert_only.sql); [`migrations/0054_immutable_ots_evidence.sql`](../migrations/0054_immutable_ots_evidence.sql); [`src-tauri/src/smt/tree.rs`](../src-tauri/src/smt/tree.rs) — `WriteOnceViolation`; [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs) |
| Snapshot consistency + SMT root across federation peers | Wire v7 gossips format-3 checkpoints, each shard-scoped with an authenticated `shard_id`; it never advertises one shard snapshot as a global ledger root. The one SLH-DSA signature binds shard, snapshot root, tree size and claimed timestamp, the append transition from `prior_root`, and the shard's SMT root. A checkpoint is `anchored_accepted` only if it extends the operator-pinned anchor under a verifying consistency proof (ADR-0049: frontier+suffix cover, envelope `{prior_size, nodes, digest}`, `prior_root` supplied by the verifier's pin, digest recomputed) or the contiguous append witness; everything else quarantines labelled or is proven equivocation, and only anchored rows anchor, cosign, or serve as latest. Wire v6 and older are refused by name (hard cutover, no dual-accept downgrade window). Checkpoint quorum (ADR-0051) is a witness layer on this acceptance, never a substitute anchor: approvals are capped (`2 ≤ M ≤ N ≤ 16`, over-roster refused pre-verify, one attempt per member), anchored satisfaction requires an explicit trusted-witness set with the origin and a counted non-origin trusted witness (a grafted roster counts but never anchors), cosign responders refuse unknown roster members and lowered thresholds, evidence mode never gates acceptance, and required mode quarantines consistency-anchored checkpoints as `quarantined_pending_witness` until anchored-satisfied — invalid or withheld approvals are delay, never equivocation. Only anchored plus witness-satisfied earns `VALID_WITNESSED`, naming both anchors; unanchored stays UNANCHORED however many witnesses sign. **Residual (D6):** snapshot consistency proves the snapshot tree extends the anchored tree; it does not prove the SMT append-only. The checkpoint binds both roots at one size, so SMT history rewriting *between* checkpoints that lands on the signed SMT root at checkpoint time is not excluded by consistency proofs and remains a stated residual for v1. Likewise a fork shown to a fresh verifier before that verifier's anchor is not stopped: the claim is anchored extension, never unanchored append-only. `signed_at` is claimed time and never orders acceptance. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs); [`src-tauri/src/federation/equivocation.rs`](../src-tauri/src/federation/equivocation.rs); [`docs/adr/ADR-0049-snapshot-consistency-proofs.md`](adr/ADR-0049-snapshot-consistency-proofs.md) |

### T3 — Forged Audit Proofs

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| SLH-DSA checkpoint signing | Each checkpoint is signed once with the persistent checkpoint SLH-DSA-SHA2-256s key over `OLY:CHECKPOINT:PQ:V1`: the key ID and three BLAKE3 digests (`OLY:SNAP:ROOT:V3`, `OLY:SNAPSHOT:PERSIST:V2`, `OLY:SMT:ROOT:V2`) binding shard, root, height, timestamp, prior root and SMT root. The row is verified before it is inserted. The external anchor `OLY:CHECKPOINT_ANCHOR:V3` binds that message and the signature with a length prefix. | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs); [`crates/olympus-crypto/src/checkpoint_v6.rs`](../crates/olympus-crypto/src/checkpoint_v6.rs) — `sign_checkpoint`, `anchor_hash` |
| Federation peer signature verification | A peer's checkpoint is stored only if it verifies under the SLH-DSA key pinned on that peer's row at registration (`peer_nodes.pq_public_key_hex`), in canonical encodings, with the append path checked. Every checkpoint is verified first; an exact statement already stored as verified then reuses its row instead of being stored twice. Equivocation locks, indexes and blocking key on the signer's key ID, shard, root, prior root and SMT root, so a replacement UUID cannot hide a fork. Co-signatures (`OLY:CHECKPOINT:QUORUM:V3`) are given only for a checkpoint already stored as `anchored_accepted` from that signer, equal in every signed field, whose anchor is not frozen. | [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs); [`src-tauri/src/federation/checkpoint_cosign.rs`](../src-tauri/src/federation/checkpoint_cosign.rs); [`src-tauri/src/federation/cosign_policy.rs`](../src-tauri/src/federation/cosign_policy.rs) |
| Canonicalization-to-inclusion composition | `canonicalization_receipt_inclusion` (ADR-0045 step 5) verifies a RISC Zero receipt against the fixed Olympus guest image, validates the one-section journal and expected source commitment, verifies a stored format-3 checkpoint's SLH-DSA signature, which covers the shard's SMT root, under a trusted checkpoint key, folds a BLAKE3 SMT existence proof to that signed shard root, and requires the leaf's `value_hash` to equal the journal's `canonical_digest`. Ingest canonicalizes declared JSON before committing it, which is what makes that equation hold. No Groth16 proof participates; every `unified_*` identifier answers `410`. | [`src-tauri/src/api/zk/mod.rs`](../src-tauri/src/api/zk/mod.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`docs/adr/ADR-0040-risc-zero-canonicalization-receipts.md`](adr/ADR-0040-risc-zero-canonicalization-receipts.md); [`docs/adr/ADR-0045-leave-groth16.md`](adr/ADR-0045-leave-groth16.md) |
| Sigstore Rekor (disabled) | Rekor submission is off. Setting `OLYMPUS_ANCHOR_REKOR_URL` only logs a warning, because no dedicated Rekor signing key exists and no other key is borrowed for it. The client code remains for a possible later decision. No new checkpoint has Rekor evidence, so do not rely on it. | [`src-tauri/src/anchoring/mod.rs`](../src-tauri/src/anchoring/mod.rs); [`src-tauri/src/anchoring/rekor.rs`](../src-tauri/src/anchoring/rekor.rs) |
| RFC 3161 timestamp token | Domain-separated BLAKE3 checkpoint digest submitted to the TSA. Receipt acceptance requires the exact nonce and `TSTInfo.messageImprint`, a valid CMS signature, an ESS signer-certificate binding (including `issuerSerial` when present), and a signer chain trusted for the time-stamping purpose at token `genTime`. Windows requires operator-reviewed roots from `OLYMPUS_ANCHOR_RFC3161_TRUST_ROOTS` and never promotes certificates from the current-user ROOT store; Unix also uses its system trust paths. SHA-256 OID `AlgorithmIdentifier` parameters must be absent or canonical DER NULL (`05 00`); invalid receipts are refused before storage. | [`src-tauri/src/anchoring/rfc3161.rs`](../src-tauri/src/anchoring/rfc3161.rs); [`src-tauri/src/anchoring/tstinfo.rs`](../src-tauri/src/anchoring/tstinfo.rs) |
| OpenTimestamps evidence | A receipt goes through three stages, each stored as a new row: pending, upgraded, verified. The upgrade parser is bounded and accepts a calendar's answer only if it extends the original digest to a Bitcoin attestation. That is still only the calendar's claim. A receipt becomes verified, and gets `verified_at`, only when its Merkle root matches an operator-pinned Bitcoin block header configured in `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS`; the header's hash and proof of work are checked too. The optional explicit Chainstack + Blockstream mode also requires a fresh, exact-manifest-bound provider observation sidecar and stores its source/digest per receipt. This is an operator-reported observation, not independent full-node validation or authenticated provider testimony. Without a usable configured manifest, receipts stay unverified in the node. | [`src-tauri/src/anchoring/ots_tree.rs`](../src-tauri/src/anchoring/ots_tree.rs); [`src-tauri/src/anchoring/ots_bitcoin.rs`](../src-tauri/src/anchoring/ots_bitcoin.rs); [`src-tauri/src/anchoring/store.rs`](../src-tauri/src/anchoring/store.rs) — `append_verified_evidence` |
| Checkpoint and anchoring schedule | A background task checkpoints every shard whose tree has grown, then submits to each configured timestamping service. It needs a checkpoint key: without one, ingest works but nothing is signed. A record is pending until the next checkpoint. Each submission is leased before network access and retried with bounded backoff, so a service may occasionally receive the same digest twice. **External evidence is optional:** with no service configured, checkpoints exist only where someone has copied them. | [`src-tauri/src/anchoring/cron.rs`](../src-tauri/src/anchoring/cron.rs); [`src-tauri/src/anchoring/upgrade_cron.rs`](../src-tauri/src/anchoring/upgrade_cron.rs); [`src-tauri/src/anchoring/store.rs`](../src-tauri/src/anchoring/store.rs) |
| Independent court-side verification | The standalone Rust verifier repeats the complete canonicalization composite (`olympus-verifier verify-canonicalization`): the fixed-image RISC Zero receipt, journal and source commitment, then the format-3 checkpoint's SLH-DSA signature under a checkpoint key the relying party pins (`--pq-public-key`), the BLAKE3 SMT fold to the signed shard root, and `value_hash == canonical_digest`. The offline verifier cannot check key-validity windows, so the relying party pins the key in force at the checkpoint. The JS/Rust/Python checkpoint-bundle verifiers check bundle v9: VALID (exit 0) only with a pinned key and pinned anchor exactly matching the carried anchor, UNANCHORED (exit 3) for no pin, no proof, or a superseded v8/v7/v6 bundle, INVALID (exit 1) with a reason code otherwise; `signed_at` is labelled claimed-time in every verdict. See [`docs/reference/court-evidence.md` §3](reference/court-evidence.md#3-independent-verification--minimal-commands) for the operator runbook. | [`verifiers/rust/src/canonicalization.rs`](../verifiers/rust/src/canonicalization.rs); [`verifiers/rust/src/bin/verify.rs`](../verifiers/rust/src/bin/verify.rs); [`verifiers/javascript/verify.js`](../verifiers/javascript/verify.js) |
| Bootstrap secrets handling | The first system API key is created once from fresh randomness and only its hash is stored. The desktop app shows it once, through `take_initial_secrets` and `InitialSecretsModal`. The web interface keeps API keys in memory only. It does store other data in the browser: recent verifications, and the operator name, email, salt and password verifier for the local unlock screen. That screen is a convenience lock, not a security boundary. | [`src-tauri/src/bootstrap.rs`](../src-tauri/src/bootstrap.rs); [`src-tauri/src/commands/secrets.rs`](../src-tauri/src/commands/secrets.rs); [`app/public-ui/src/lib/storage.ts`](../app/public-ui/src/lib/storage.ts); [`app/public-ui/src/hooks/useStartupGate.ts`](../app/public-ui/src/hooks/useStartupGate.ts) |
| Dual-root / snapshot binding | File commits append each record to the shard's BLAKE3 snapshot tree (ADR-0048 step 4); legacy `merkle_root` / `poseidon_root` fields are compatibility aliases when surfaced. A record's snapshot path and the parser-bound BLAKE3 SMT proof are each verified as plain paths under roots that one format-3 checkpoint signature covers. The SMT leaf hash itself binds `shard_id`, `key`, `value_hash`, `parser_id`, `canonical_parser_version`, and `model_hash`; it does **not** include the compatibility `poseidon_root` column. | [`src-tauri/src/api/ingest/files/snapshot.rs`](../src-tauri/src/api/ingest/files/snapshot.rs) — snapshot append; [`src-tauri/src/api/monitor/proof_blake3.rs`](../src-tauri/src/api/monitor/proof_blake3.rs) — BLAKE3 SMT membership under the signed shard root |

### T4 — Over-Redaction or Secret Redaction

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Redaction commitment | At ingest, parts of a supported document (PDF, Office, XML, text) are committed as hiding leaves and folded into its `original_root`. The blinding values depend on a secret, the document and the shard, so equal text in two shards does not give equal leaves. A file that cannot be split is committed whole and cannot be redacted | [`src-tauri/src/zk/segment.rs`](../src-tauri/src/zk/segment.rs); [`crates/olympus-crypto/src/redaction.rs`](../crates/olympus-crypto/src/redaction.rs) |
| Redaction proof binding | The V5 verifier (`verify_bundle`, ADR-0048 step 5), called with `verify_fold = true`, deterministically replays the redacted artifact, derives offsets/labels from the artifact, recomputes revealed leaves, checks destroyed redacted spans and folds to `original_root`; with `verify_fold = false` it skips the replay and fold. In both modes it checks the segment table and verifies the issuer's SLH-DSA-SHA2-256s signature over the segment table against a pinned redaction issuer key | [`verifiers/rust/src/redaction.rs`](../verifiers/rust/src/redaction.rs); [`verifiers/javascript/test_redaction.js`](../verifiers/javascript/test_redaction.js); [`docs/adr/ADR-0048-post-quantum-archival-suite.md`](adr/ADR-0048-post-quantum-archival-suite.md) |
| Leftover copies of hidden text | For word-level redaction, Olympus looks for the hidden words in places the redaction cannot change, such as metadata, annotations, attributes and comments. For object-level PDF redaction it reports risky relationships, such as an annotation whose appearance is stored separately. This reduces mistakes; it is not proof that nothing leaks | [`src-tauri/src/zk/segment/pdf_textrun_leaks.rs`](../src-tauri/src/zk/segment/pdf_textrun_leaks.rs); [`src-tauri/src/zk/segment/text_copies.rs`](../src-tauri/src/zk/segment/text_copies.rs); [`src-tauri/src/zk/pdf_redaction_warnings.rs`](../src-tauri/src/zk/pdf_redaction_warnings.rs) |
| Length of hidden text | A hidden unit becomes a token of fixed size (ADR-0034), and an Office file's stored character counts must be hidden together with a word. **The layout around a hidden word can still give its length away; see T4b** | [`src-tauri/src/zk/segment/pdf_textrun.rs`](../src-tauri/src/zk/segment/pdf_textrun.rs); [`src-tauri/src/zk/segment/ooxml_word_copies.rs`](../src-tauri/src/zk/segment/ooxml_word_copies.rs) |
| Semantic equivalence | For declared JSON, canonicalization ensures that formatting changes do not mask content changes | [`crates/olympus-crypto/src/canonical.rs`](../crates/olympus-crypto/src/canonical.rs) — JCS/RFC 8785 structure plus NFC normalization of keys and string values, and exact-decimal numbers (not ECMAScript doubles); the module header lists the full rule set |

> **Verifier note:** checking a redacted document takes two steps. The bundle
> replay proves that the released file folds to `original_root` and that the
> issuer signed it. The record's snapshot path then binds that `original_root`, and
> the content hash, to a signed checkpoint. A bundle on its own does not show that
> the original was ever in the ledger.

#### T4a — Binding the canonical content to the ledger

Two bindings connect content to the ledger. Each is a path under a root that a
format-3 checkpoint's one SLH-DSA signature covers:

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
digest equality. `docs/reference/court-evidence.md` §3 gives the commands.

**Implementation evidence:**
- [`src-tauri/src/api/ingest/files/snapshot.rs`](../src-tauri/src/api/ingest/files/snapshot.rs) —
  appends each record to the shard's BLAKE3 snapshot tree after server-side
  file hashing; the next checkpoint signs the root.
- [`crates/olympus-crypto/src/checkpoint_v6.rs`](../crates/olympus-crypto/src/checkpoint_v6.rs) —
  `verify_record`, and the three digests the checkpoint signature covers.
- [`src-tauri/src/api/redaction/`](../src-tauri/src/api/redaction/) —
  V5 SLH-DSA-signed redaction bundles and manifest-backed redaction transforms.

#### T4b — What a hidden word can still give away

Hiding a word removes its text, not every trace of it. The number and place of the
hidden units stay visible by design. In a file redacted word by word, a reader may
also learn:

- **PDF: the width of the word.** Everything between the words is committed and copied
  byte for byte, including coordinates. Where the PDF places the text after the hidden
  word separately, the distance is still in the file: the width of the hidden word, plus
  the space after it. That can pick one name from a short list. The
  same holds for an underline, a highlight or a link area drawn around the word. A
  black bar drawn over the gap would not help.
- **PDF: the number of letters.** Some PDFs place each letter on its own. Each letter
  is then a unit of its own and leaves its own token.
- **PDF: which letters.** An embedded font often holds only the letters the document
  uses. The font is copied unchanged, so a letter that occurs only in the hidden word
  is still listed there.
- **Office: hints from the layout.** A column fitted to its widest cell, a text box
  sized to its text, and the stored line and page counts are kept. A word that Office
  stores in several pieces leaves one token for each.

For PDFs Olympus checks two of these. It **refuses** to hide a word while a letter that
only the hidden words use would stay in a font marked as a subset
([`pdf_textrun_letters.rs`](../src-tauri/src/zk/segment/pdf_textrun_letters.rs)). It
**warns** when text placed separately right after a hidden word shows its width, which
includes words placed letter by letter
([`pdf_textrun_width.rs`](../src-tauri/src/zk/segment/pdf_textrun_width.rs)). Neither is
a guarantee. Not looked at: underlines, highlights and link areas, what the spacing of a
justified line or the start of a centred one gives away, fonts that give no widths, and
the Office hints above.

Where the length of a hidden word matters, commit the PDF at object granularity and hide
the whole text block. Its coordinates go with it, but its fonts stay unless they are
hidden too.

### T5 — Infrastructure / Operational Attacks

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| DB connection resilience and least privilege | pg_embed embedded PostgreSQL; external mode uses a neutral owner and the exclusive form of a database-scoped lifecycle lock to revoke runtime login, prove session/prepared-transaction quiescence, harden before/after migration, verify a closed semantic catalog and arbitrary grantees, and restore runtime access last. A gap-free handoff leaves every physical runtime connection holding the shared form, blocking a competing starter before mutation. TLS hostname verification, value-blind errors, and lock/identity/owner/path/ACL/catalog re-attestation apply to every runtime checkout. | [`src-tauri/src/db/`](../src-tauri/src/db/) — `embedded::init_embedded()`, `external::connect_external()`; [`docs/reference/external-postgresql-roles.md`](reference/external-postgresql-roles.md) |
| Supply-chain integrity | `cargo audit`, `cargo deny`, `cargo vet` and CycloneDX SBOMs run when a change touches dependencies or CI. Release installers carry checksums, build attestations and SBOM attestations. Many dependencies are exempted from `cargo vet` rather than reviewed | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) — `supply-chain` job; [`release-provenance.md`](reference/release-provenance.md); [`supply-chain/EXEMPTION_RATIONALE.md`](../supply-chain/EXEMPTION_RATIONALE.md) |
| Static security analysis | `cargo clippy -D warnings`, Semgrep rules for Olympus invariants, and CodeQL's extended queries for Rust, JavaScript/TypeScript and Python | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) ; [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml) |
| DoS hardening (inbound) | Request timeouts (60 s; 300 s for proving), a 128 MB body limit, a 100 MB file limit, two buffered uploads at a time, and per-minute rate limits. Limits are keyed by connection address and listener, never by a forwarded header, and all loopback callers share one bucket | [`src-tauri/src/server/mod.rs`](../src-tauri/src/server/mod.rs); [`src-tauri/src/state.rs`](../src-tauri/src/state.rs); [`src-tauri/src/api/ingest/files/route.rs`](../src-tauri/src/api/ingest/files/route.rs) |
| DoS hardening (outbound — anchoring backends) | Successful receipt bodies have a 10 MiB streamed cap; non-success diagnostic bodies stop at 8 KiB; the shared `reqwest::Client` also has a wall-clock timeout. No anchoring path uses unbounded `.text()` or `.bytes()` buffering. | [`src-tauri/src/anchoring/http_limits.rs`](../src-tauri/src/anchoring/http_limits.rs); [`src-tauri/src/anchoring/rfc3161.rs`](../src-tauri/src/anchoring/rfc3161.rs); [`src-tauri/src/anchoring/rekor.rs`](../src-tauri/src/anchoring/rekor.rs); [`src-tauri/src/anchoring/ots.rs`](../src-tauri/src/anchoring/ots.rs) |
| Canonicalization zkVM exhaustion | Source and canonical output are each capped at 1 MiB, every execution is capped at 2^30 user cycles, and local proving uses a single-permit queue. The committed eight-shape cycle report peaks at 749,640,464 user cycles, leaving roughly 30.2% of the enforced ceiling unused. | [`crates/olympus-crypto/src/canonical_proof.rs`](../crates/olympus-crypto/src/canonical_proof.rs); [`src-tauri/src/zk/canonicalization.rs`](../src-tauri/src/zk/canonicalization.rs); [`src-tauri/src/api/zk/mod.rs`](../src-tauri/src/api/zk/mod.rs); [`proofs/zkvm/canonicalization/cycle-report.json`](../proofs/zkvm/canonicalization/cycle-report.json) |
| Concurrent SMT writer safety (audit H-4) | `begin_write` holds a transaction-scoped lock across the whole read-modify-write in `update_batch`. Leaves and nodes commit or roll back together, and the refreshed cache is published only after the commit succeeds | [`src-tauri/src/smt/backend.rs`](../src-tauri/src/smt/backend.rs) — `begin_write`; [`src-tauri/src/smt/tree.rs`](../src-tauri/src/smt/tree.rs) — `update_batch` |
| Standalone verifier resource exhaustion | `verify-canonicalization` bounds its inputs: it reads the receipt file up to the maximum base64-encoded receipt size and the SMT evidence file up to 1 MiB, through a bounded reader, before parsing either. | [`verifiers/rust/src/bin/verify.rs`](../verifiers/rust/src/bin/verify.rs) |
| SBT replay race (audit H-3 / PR #1163) | `key_credentials.commit_id` has a UNIQUE constraint (migration 0040); the issue path uses `INSERT … ON CONFLICT (commit_id) DO NOTHING RETURNING id` with an idempotent loser path that returns the canonical row. Concurrent issuance over the same `(holder, type, ...)` tuple resolves to a single canonical credential. | [`migrations/0040_key_credentials_commit_id_unique.sql`](../migrations/0040_key_credentials_commit_id_unique.sql); [`src-tauri/src/api/credentials/issue.rs`](../src-tauri/src/api/credentials/issue.rs) — `issue_credential` |

### T6 — Hostile Documents

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| Resource limits | At most 64 MiB from any one decompression, 65,536 redactable parts per document, bounded nesting depth, and two parses at a time. An over-limit document falls back to a coarser split or is committed whole | [`src-tauri/src/zk/segment.rs`](../src-tauri/src/zk/segment.rs) — `MAX_INFLATE`, `MAX_REDACTION_SEGMENTS`; [`src-tauri/src/zk/pdf_objects.rs`](../src-tauri/src/zk/pdf_objects.rs); [`src-tauri/src/api/ingest/files/cpu.rs`](../src-tauri/src/api/ingest/files/cpu.rs) |
| Fuzzing | Nightly fuzzing covers the PDF, Office and XML parsers, the crypto primitives and the Rust verifier. Inputs that hang count as failures for the document parsers | [`.github/workflows/fuzz-nightly.yml`](../.github/workflows/fuzz-nightly.yml); [`fuzz/fuzz_targets/`](../fuzz/fuzz_targets/) |

**Residual:** the parsers run inside the main process, not in a sandbox. A flaw in
one can affect the whole node.

### T7 — Unauthorized Access

| Property | Mitigation | Evidence |
|----------|-----------|---------|
| API keys and scopes | Keys are random and stored only as BLAKE3 hashes. The mapping from credential type to scopes is fixed in code, and an unknown type grants nothing | [`src-tauri/src/api/middleware/auth.rs`](../src-tauri/src/api/middleware/auth.rs) |
| Shard ownership | `POST /ingest/files` accepts only a registered, active shard. If the shard has an owner, only that account or an `admin` key can write to it | [`src-tauri/src/api/shards.rs`](../src-tauri/src/api/shards.rs) — `authorize_write` |
| Signed admin requests | Production requires a signed, time-limited request with a single-use nonce for high-risk admin changes, in addition to the admin key. Break-glass admin recovery is the documented exception | [`src-tauri/src/api/middleware/signed_request.rs`](../src-tauri/src/api/middleware/signed_request.rs); [`key-rotation.md`](guides/key-rotation.md#recovering-a-lost-or-expired-admin-key) |
| Credential authority and revocation | A credential counts only if its SLH-DSA signature verifies under a key trusted to issue at that time; the key never comes from the credential's own row. Signed revocation epochs detect a revocation that was erased from the database or rolled back (ADR-0052) | [`src-tauri/src/api/credentials/`](../src-tauri/src/api/credentials/); [`src-tauri/src/trust/runtime.rs`](../src-tauri/src/trust/runtime.rs); [`crates/olympus-crypto/src/revocation_epoch.rs`](../crates/olympus-crypto/src/revocation_epoch.rs) |
| Web pages in the operator's browser | The API accepts only loopback `Host` names and refuses browser requests from other sites or local ports unless their origin is allowed. This is not authentication | [`src-tauri/src/server/mod.rs`](../src-tauri/src/server/mod.rs) — `validate_loopback_host`, `refuse_cross_site` |
| Desktop file access | The interface can ask the app to read only files that the user picked in a dialog or dropped on the window | [`src-tauri/src/commands/approved_paths.rs`](../src-tauri/src/commands/approved_paths.rs) |
| Existence queries | The absence-proof route requires a key with `read`, `verify` or `admin`, and is not served over Tor, because answers reveal whether a record exists | [`src-tauri/src/api/monitor/proof_blake3.rs`](../src-tauri/src/api/monitor/proof_blake3.rs) |

**Residual:** a stolen API key works until it expires or is revoked, and keys minted
through `POST /admin/users/{user_id}/keys` do not expire. A local process that has a
key, or that runs as the same operating system user, is not stopped by the browser
checks.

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
signed statements are claimed time unless an external anchor (Bitcoin
or RFC 3161 timestamping, when configured) binds them.
