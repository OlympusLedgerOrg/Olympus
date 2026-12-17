# Executive Summary

## Olympus — Executive Summary

**Olympus is a verifiable ledger for sensitive information.**
It turns institutional data, compliance actions, and oversight decisions into **cryptographically provable facts**—not dashboards, not trust-me PDFs, not promises.

At its core, Olympus answers one question with mathematical certainty:

> **"Can any party independently verify that this record existed at a specific time, hasn't been altered, and is part of the official state?"**

The answer is **yes** — independently and offline.

---

## What Olympus Is

Olympus is a **CD-HS-ST (Constant-Depth Hierarchical Sparse Tree)**–backed integrity ledger that provides:

- **Append-only records** (no silent edits, no deletions)
- **Cryptographic proofs** of existence and non-existence
- **Jurisdictional sharding** encoded directly into the key space (county, period, stream)
- **A single global state root** — one 256-level Sparse Merkle Tree commits all records across all shards
- **Offline verification** using modern cryptography (BLAKE3,
  SLH-DSA-SHA2-256s checkpoint/credential/redaction signatures, RISC Zero
  receipts; Ed25519 remains in admin/dataset/ingest/envelope/Tor/RFC 3161
  paths and ML-DSA is not implemented, so Olympus is not PQ-only)

Think of it as **Certificate Transparency for institutions**, generalized to *any* sensitive record.

---

## What Problem It Solves

Today’s institutional accountability failures are not abstract—they are structural:

- Records quietly edited or “corrected”
- Audit responses that can’t be independently verified
- Reviews that rely on institutional trust instead of proof
- Stakeholders forced to believe screenshots, PDFs, or assurances

Olympus replaces **trust** with **verification**.

If a record is real, Olympus can prove it.
If it’s missing, Olympus can prove *that too*.

---

## Architecture (Plain English)

### 1. One Global Tree (CD-HS-ST)
All records across all jurisdictions live in a **single 256-level Sparse Merkle Tree**. Shard identity is encoded directly into the leaf key:

```
key = H(GLOBAL_KEY_PREFIX || shard_id || record_key)
```

- Each record is a cryptographic leaf in this global tree
- Shard boundaries are logical (encoded in the key), not physical (no separate per-shard trees)
- Updates are append-only and ordered within each shard
- The tree root represents the **entire system state** across all shards

This replaces an earlier two-tree model (per-shard SMT + forest SMT) that had consistency hazards.

### 2. Shard Checkpoints (Jurisdictional Snapshots)
Each shard's records append to its depth-32 BLAKE3 snapshot tree, and
checkpoint ticks produce a format-3 **checkpoint** for shards that grew:

- One SLH-DSA-SHA2-256s signature over the snapshot root statement, the
  append transition, and the shard's BLAKE3 SMT root (ADR-0048)
- Includes shard ID, tree size and timestamp in the signed statement
- Anyone can verify authenticity against a pinned checkpoint key
  without trusting the operator (bundle v9; no Ed25519 leg)

### 3. Ledger Entries (Tamper-Evident Chain)
Every commit is recorded as a chained **ledger entry**:

- Each entry includes the hash of the previous entry (chain linkage)
- The global tree root is cryptographically bound into the entry hash
- Breaking or reordering the chain is detectable by any observer

---

## What Can Be Proven

Olympus supports cryptographic proofs for:

- **Record existence**
  “This exact record was committed at this time.”

- **Record non-existence**
  “This record did *not* exist at this time.”

- **Shard inclusion**
  “This jurisdiction’s ledger is part of the global state.”

- **Global state verification**
  “All shards roll up into this signed root.”

- **Dataset membership and non-membership**
  “This dataset version committed this record — or did not commit that one.”
  A dataset manifest (ADR-0027) binds parser provenance — including the
  parser's model artifact, not the trained model — into every leaf and commits
  millions of records with one small anchored blob. The
  [EU AI Act crosswalk](compliance/eu-ai-act-mapping.md) maps it to
  training-data documentation duties; it proves what was committed, not what a
  model actually trained on.

These proofs are small, fast, and verifiable in browsers, scripts, or court filings.

---

## Why This Is Different

| Typical GovTech | Olympus |
|-----------------|---------|
| Centralized databases | Cryptographic commitments |
| Editable records | Append-only ledger |
| Trust-based audits | Proof-based verification |
| APIs you must believe | Proofs you can verify |
| “Transparency portals” | Mathematical transparency |

Olympus does not *visualize* trust.
It **eliminates the need for it**.

---

## Who This Is For

- **Stakeholders** who want proof, not promises
- **Auditors** who need receipts that survive scrutiny
- **Oversight bodies** who don’t trust PDFs
- **Institutions** that want credibility without reputational risk
- **Regulators** who need verifiable timelines

---

## Status

Olympus is in active development at **v0.10** and is intentionally **pre-v1**.
The desktop app, the core ledger, and the cryptographic proof system are live.
No trusted-setup ceremony gates launch: ADR-0045 retired Groth16 and its
ceremony keys/scripts, and ADR-0048 replaced Baby Jubjub/Poseidon/Pedersen
evidence with BLAKE3 + SLH-DSA. See [`ROADMAP.md`](ROADMAP.md).

The implementation includes:

- A working CD-HS-ST — a single global 256-level Sparse Merkle Tree with shard
  identity encoded into the leaf key (`olympus_crypto::smt`), as described under
  [Architecture](#1-one-global-tree-cd-hs-st) above.
- A depth-32 BLAKE3 ledger snapshot path per record, covered by the
  shard's SLH-DSA-signed format-3 checkpoint (ADR-0048) and verifiable
  offline against a pinned checkpoint public key. Bundle v9 carries no
  Ed25519 leg; superseded bundles are refused as UNANCHORED, never VALID.
- No Groth16 proof generation or verification: ADR-0045 retired every
  Circom circuit (`document_existence`, `non_existence`,
  `federation_quorum`, the `unified_*` family) and ADR-0030 had already
  retired `redaction_validity`. Record existence is the signed BLAKE3
  snapshot path, anchored absence is a BLAKE3 SMT proof under the signed
  shard root, quorums are explicit SLH-DSA approval sets, and redaction
  V5 is an SLH-DSA signature over a BLAKE3 Merkle fold of hiding leaves.
- Canonicalization as `canonicalization_receipt_inclusion`: a receipt
  from a fixed RISC Zero guest running the exact shared Rust
  JCS/NFC/decimal canonicalizer, composed with BLAKE3 SMT membership
  under a signed shard root. Local RISC Zero proving is an explicit
  `zkvm-prover` feature on supported Linux environments, including WSL2
  for Windows operators; native Windows verification does not depend on
  a remote prover.
- A Tauri 2 desktop app with an embedded Axum HTTP server and embedded
  PostgreSQL (`pg_embed`) — no external Python, Go, Node, or Docker
  required at runtime. Windows / Linux / macOS native installers are
  produced by `cargo tauri build`.
- Deterministic, auditable commit logic with SERIALIZABLE transactions and
  per-shard advisory locks for snapshot-index assignment.
- External anchoring (RFC 3161, Sigstore Rekor, OpenTimestamps) behind
  feature-gated `OLYMPUS_ANCHOR_*` env vars.
- Cross-language verifier conformance against Rust and JavaScript
  reference implementations (`verifiers/`).
- Multiple completed security audit rounds. Active rollout items and
  unfixed findings are tracked privately and **not** enumerated in this
  public summary.

The Python FastAPI server and the Go sequencer service were retired in
**v0.9.0**. The Tauri + Axum desktop is now the only first-party runtime.

---

## The Point

Olympus is built on a simple idea:

> **If an institutional action matters, it should be provable.**

No hype.
No tokens.
No vibes.

Just receipts.
