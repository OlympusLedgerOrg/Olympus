# External audit scope: Olympus core

**Status:** draft brief for an independent security audit. No auditor is engaged. Code sizes and
file names were checked against `main` at `610c48d` (2026-12-23); the audit itself will use a
[frozen commit](#before-the-audit-starts).

An independent audit is a [v1.0 requirement](../ROADMAP.md). So far Olympus has only had internal
reviews, listed in [README.md](README.md). Dataset manifests have their
[own brief](manifest-external-audit-scope.md).

## What Olympus claims

Olympus is a desktop app and server that records document hashes in an insert-only ledger, signs
checkpoints of it, and issues proofs that other people can check offline. The audit should test
these claims:

1. **Inclusion.** Nobody can produce a valid proof for a record that is not under a signed
   checkpoint.
2. **Absence.** An anchored absence proof cannot be produced for a record that is in the signed tree.
3. **Append-only.** A verifier who pins an anchor will not accept a later checkpoint whose snapshot
   tree does not extend it.
4. **Redaction.** A redacted document that verifies came from the committed original, shows which
   parts were removed, and does not reveal them.
5. **Canonicalization.** A valid receipt binds private JSON to the canonical digest in the ledger.
6. **Authority.** Only holders of the right key, scope or shard ownership can write, issue, revoke
   or administer.
7. **Agreement.** The producer and every verifier accept and reject the same evidence, or the
   difference is documented.

## Scope by priority

Line counts are approximate. They include comments and inline tests, so they overstate the code to
read. If the budget does not cover everything, take the tiers in order.

### Tier 1: proofs and signatures

A flaw here breaks the main promise and may invalidate evidence already issued.

| Area                                 | Where                                                                                                                                       | Lines                            |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| Hashing, trees, canonical JSON, signed statements | `crates/olympus-crypto/src/`                                                                                                   | 16,200                           |
| Persistent sparse Merkle tree        | `src-tauri/src/smt/`                                                                                                                        | 3,900                            |
| Checkpoint creation and verification | `src-tauri/src/anchoring/own_checkpoint.rs`, `checkpoint_pq.rs`, `consistency_serving.rs`; `src-tauri/src/api/checkpoint_bundle.rs`, `monitor/` | Part of tier 2 and 3 totals |
| Offline verifiers                    | `verifiers/rust/src/`, `verifiers/javascript/`, `clients/python/src/`                                                                       | 9,900 + 11,100 + 3,800           |
| Canonicalization receipts            | `proofs/zkvm/`, `src-tauri/src/zk/canonicalization.rs`, `src-tauri/src/api/zk/`                                                             | 400 for the guest and host tools |

Questions to answer:

- Can any two signed or hashed statements be confused with each other? Check domain tags, length
  prefixes and field order.
- Are existence and absence proofs sound when the prover is hostile, including the shard-subtree fold
  that uses only 192 of the 256 siblings?
- Do lazily stored tree nodes (`LAZY_DEPTH` 72, `CANOPY_RECOMPUTE_CAP` 1024) always give the same
  root as the in-memory reference tree, including for crowded prefixes, concurrent writers and
  failed transactions?
- Is SLH-DSA-SHA2-256s used correctly: context strings, randomizer, key checks and key separation?
- Does a consistency proof really prove extension of the pinned anchor?
- Can crafted JSON make two different meanings share a digest, or make implementations disagree?
  Olympus deliberately differs from RFC 8785 in NFC normalization and number handling.
- Is the RISC Zero guest image pinned and checked, is its journal decoded safely, and is it bound to
  the right ledger record?
- Can any verifier report VALID when a key, anchor, witness or trust list is missing, stale or wrong?

### Tier 2: untrusted input and access control

| Area                              | Where                                                                                | Lines           |
| --------------------------------- | ------------------------------------------------------------------------------------ | --------------- |
| Document parsers and redaction    | `src-tauri/src/zk/`, `src-tauri/src/api/redaction/`, `crates/olympus-crypto/src/redaction_*.rs` | 18,900 in `zk/` |
| HTTP API, authentication, ingest  | `src-tauri/src/api/`, `src-tauri/src/server/`                                        | 26,400 in `api/` |
| Credentials, trust lists, revocation | `src-tauri/src/api/credentials/`, `src-tauri/src/trust/`, `sbt_pq.rs`, `trust_*.rs` and `revocation_epoch.rs` in `olympus-crypto` | 4,900 in `trust/` |
| Database setup and migrations     | `src-tauri/src/db/`, `migrations/`, `pg-embed-local/`                                | 9,300 + 4,300 + 9,200 |

Questions to answer:

- Can a crafted PDF, Office file, XML or text file cause a crash, a hang, unbounded memory use or a
  decompression bomb?
- Can redacted content survive in the output, for example in metadata, fonts, duplicate streams or
  earlier revisions, or be recovered by guessing against the commitments?
- Can a caller gain scopes, write to another owner's shard, replay a signed request, or use recovery
  routes to take over an account?
- Can a revoked credential, a removed key or a stale trust list still be accepted?
- Can a web page in the operator's browser, or another local process, misuse the loopback API?
- Is the insert-only rule enforced on every write path?
- Are the embedded PostgreSQL download, start-up and role separation safe?

### Tier 3: network, desktop and delivery

| Area                      | Where                                                                                      | Lines  |
| ------------------------- | ------------------------------------------------------------------------------------------ | ------ |
| External timestamping     | `src-tauri/src/anchoring/` (RFC 3161, Rekor, OpenTimestamps)                               | 15,700 |
| Federation and quorum     | `src-tauri/src/federation/`, `src-tauri/src/quorum/`, `checkpoint_quorum.rs` in `olympus-crypto` | 10,100 in `federation/` |
| Desktop boundary          | `src-tauri/src/commands/`, Tauri capabilities and CSP; secret handling and in-app verification in `app/public-ui/src/` | 1,600 in `commands/` |
| Build and release         | `.github/workflows/`, `scripts/verify-release.*`, `deny.toml`, `supply-chain/`             | —      |

Federation is an optional Cargo feature and is off by default, so it can be a separate engagement.

Questions to answer:

- Can a hostile timestamping service or peer get a false receipt, checkpoint or approval accepted?
- Can a peer hide equivocation, freeze an honest node or exhaust its resources?
- Can content shown in the webview reach commands, files or secrets that it should not?
- Can a pull request or dependency reach release credentials, or get unreviewed code into a release?

## Out of scope

- Third-party services, and the internals of BLAKE3, SLH-DSA, Ed25519, the RISC Zero proof system,
  PostgreSQL and Tor. How Olympus uses them **is** in scope. A review of the `slh-dsa` crate itself
  is worth pricing as an extra, because every checkpoint depends on it.
- Retired Groth16, Baby Jubjub, Poseidon and Pedersen artifacts, except to confirm that they are
  refused.
- General UI quality, performance, and the development tooling in `tools/`.
- Legal admissibility of evidence.
- Testing against live nodes, peers, public timestamping services or GitHub. Use a local build.

## Who the attacker is

Start from the [threat model](../threat-model.md). The important cases are:

- someone who submits documents, proofs or API requests;
- a holder of a low-privilege API key;
- an **operator** who wants to rewrite, hide or misstate history, because verifiers must not have to
  trust the operator;
- a malicious federation peer, witness or timestamping service;
- someone with direct write access to the database;
- a web page or local process on the operator's machine; and
- a contributor or dependency trying to compromise a release.

## Known limits

These are already accepted or documented. Report one only if the effect is worse than described, or
if a document or the UI claims otherwise.

- A stolen signing key can sign false statements, and there is no in-band notice for a compromised
  checkpoint key ([key-rotation.md](../key-rotation.md)).
- Olympus cannot prove that every record was submitted, or that submitted content is true.
- Snapshot consistency does not prove that the sparse Merkle tree only grew between checkpoints
  ([ADR-0049](../adr/ADR-0049-snapshot-consistency-proofs.md), residual D6).
- A fork made before the verifier's anchor is not detected.
- Signed timestamps are the signer's claim unless external evidence supports them.
- Olympus does not claim to be post-quantum overall. The threat model lists where Ed25519 remains.
- Canonicalization receipts reveal lengths, and predictable content can be guessed.
- `slh-dsa` 0.2.0, the RISC Zero crates and other dependencies have not been source-audited by
  Olympus ([EXEMPTION_RATIONALE.md](../../supply-chain/EXEMPTION_RATIONALE.md)).
- Credential evidence can be verified offline only with the JavaScript verifier.
- ADR-0041, ADR-0050 and ADR-0052 are still marked Proposed although all or part of each has shipped.

## Before the audit starts

For the Olympus maintainer:

- [ ] **Refresh the threat model.** It still describes an Ed25519 signature on each checkpoint
      anchor, says the persistence challenge is not built, and names functions that no longer exist.
      Until this is done, treat the code and accepted ADRs as authoritative.
- [ ] Choose and tag a commit, and stop format changes in tier 1 until the audit ends.
- [ ] Settle the three Proposed ADRs above.
- [ ] List every open finding from earlier reviews. Share unpublished ones privately.
- [ ] Confirm that the build and tests pass from a clean clone at the tagged commit.
- [ ] Name one contact, and agree on a private channel and a response time.
- [ ] Decide the budget, and so which tiers are included.

## Material for the auditors

- [Architecture](../architecture.md), [threat model](../threat-model.md) and the
  [ADR index](../adr/README.md). Start with ADR-0005, 0022, 0030, 0031, 0040, 0041, 0044, 0045, 0048,
  0049, 0051 and 0052.
- "Critical Invariants" in [AGENTS.md](../../AGENTS.md), the most detailed statement of the rules.
- Formats: [checkpoint bundle](../checkpoint-bundle-schema.md) and
  [proof bundle](../proof-bundle-v1.md).
- Shared test vectors in `verifiers/test_vectors/`, samples in `verifiers/samples/`, and fuzz targets
  in `fuzz/` and `verifiers/rust/fuzz/`.
- Earlier [internal reviews](README.md). They are frozen at their dates, and some findings have since
  been fixed.

[development.md](../development.md) covers setup. These commands run the core checks from the
repository root:

```bash
cargo test --locked -p olympus-crypto --all-features   # without the flag, feature-gated modules are skipped
(cd verifiers/rust && cargo test --locked)
(cd verifiers/javascript && npm ci && npm test)
```

The database tests listed in `scripts/embedded-postgres-tests.sh` start a real PostgreSQL server, so
run them as a non-root user.

## What we ask for

- A report naming the commit, tiers and methods covered, and **what was not covered**.
- For each finding: severity and reasoning, affected files, impact, steps or a test that reproduces
  it, and a suggested fix.
- An answer to each question above for the tiers in scope, including "no issue found".
- New test vectors or fuzz inputs where they help.
- A retest of the fixes, and a version of the report that can be published.

Report Critical and High findings straight away, through a private
[GitHub Security Advisory](https://github.com/OlympusLedgerOrg/Olympus/security/advisories/new), not
at the end. [SECURITY.md](../../SECURITY.md) gives the disclosure terms.

The audit is complete when no Critical or High finding is open, every Medium has a fix or a written
decision with an owner, fixes have been retested, and the report is published. A completed audit
covers only the commit and tiers it names. It is not a guarantee that Olympus is secure.
