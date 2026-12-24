# Olympus Documentation

Welcome to the Olympus docs. Start here based on your role.

> Want the one-page overview instead? <https://olympusledgerorg.github.io/Olympus/> — GitHub Pages serves it from this folder ([`index.html`](index.html)); [landing-page.md](landing-page.md) explains what it claims and how it is published.

---

## 🚀 Quick Navigation

### I'm new to Olympus

1. **[Executive Summary](executive-summary.md)** (5 min) — What Olympus is and why it exists
2. **[Quick Start](quickstart.md)** (15 min) — Install or build from source
3. **[Threat Model](threat-model.md)** (20 min) — What we protect against, in plain language

### I need to prove what's in a training dataset

**[Dataset provenance](dataset-provenance.md)** — What Olympus proves about a dataset, what it does not, and the status of each piece. Then [ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md) and the [EU AI Act crosswalk](compliance/eu-ai-act-mapping.md).

Need a node to anchor a manifest? [Running a node without the desktop app](headless-node.md) (preview, pre-v1).

### I need to verify proofs in court

**[Evidence Pack](court-evidence.md)** — How to independently verify Olympus bundles without trusting any operator. Written for lawyers and expert witnesses.

### I'm documenting an AI training dataset

1. **[Dataset provenance overview](dataset-provenance.md)** — the two layers, field semantics, guarantees and limits
2. **[EU AI Act crosswalk](compliance/eu-ai-act-mapping.md)** — committed fields → Art. 10/11/12, GPAI Art. 53, Annex IV
3. **[ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md)** — dataset-manifest commitments (implemented CLI/SDK)
4. **[RFC-0000](rfcs/0000-content-addressed-dataset-commitments.md)** — content-addressed commitments (draft, exact P1 core)
5. **[Throughput](benchmarks/manifest-throughput.md)** — what a 1M-record commit costs

### I'm running a federation node

1. **[Quick Start](quickstart.md)** — Install the binary
2. **[Federation Runbook](federation.md)** — How to join a multi-node federation over Tor
3. **[SBT Deployment](sbt-deployment.md)** — How to issue and verify credentials
4. **[Governance](governance.md)** — Decision-making and security response

### I'm contributing code

1. **[../CONTRIBUTING.md](../CONTRIBUTING.md)** — How to submit PRs (DCO sign-off required)
2. **[Governance](governance.md)** — How Olympus makes decisions
3. **[MAINTAINERS.md](MAINTAINERS.md)** — Roles and the contributor ladder
4. **[Coverage](coverage.md)** — Test coverage expectations (85% gate)

### I'm auditing the protocol

1. **[Threat Model](threat-model.md)** — What we claim to protect
2. **[Evidence Pack](court-evidence.md)** (§§5-9) — Ceremony integrity and cryptographic assumptions
3. **[Architecture Decision Records](adr/)** — Why we made each design choice
4. **[../AGENTS.md](../AGENTS.md)** — Critical Invariants (the safety constraints we never break)

---

## 📖 Architecture Decision Records (ADRs)

All protocol decisions are recorded in [adr/](adr/). Key ones:

| ADR                                                                    | Topic                                           | Status                    |
| ---------------------------------------------------------------------- | ----------------------------------------------- | ------------------------- |
| [ADR-0003](adr/0003-parser-version-leaf-domain-separator.md)           | Parser version binding in leaf hash             | **Accepted**              |
| [ADR-0004](adr/0004-model-hash-leaf-domain-separator.md)               | Model hash binding in leaf hash                 | **Accepted**              |
| [ADR-0005](adr/0005-structured-leaf-prefix-shard-binding.md)           | Shard-ID binding + structured leaf prefix       | **Accepted**              |
| [ADR-0022](adr/ADR-0022-smt-lazy-deep-node-storage.md)                 | Lazy node storage for the persistent SMT        | **Accepted**              |
| [ADR-0025](adr/ADR-0025-pdf-object-level-redaction.md)                 | PDF object-level redaction commitment           | **Accepted, amended**     |
| [ADR-0026](adr/ADR-0026-multiformat-object-redaction-producer.md)      | Multi-format object redaction producer          | **Accepted, implemented** |
| [ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md)               | Dataset-manifest commitments + CLI/SDK          | **Accepted, implemented** |
| [ADR-0030](adr/ADR-0030-redaction-signed-merkle-drop-groth16.md)       | Signed-Merkle redaction; drop redaction Groth16 | **Accepted, implemented; superseded in part by ADR-0048** (V5 SLH-DSA/BLAKE3) |
| [ADR-0031](adr/ADR-0031-transition-attestations-insert-only-ledger.md) | Transition attestations + insert-only ledger    | **Accepted, implemented** |
| [ADR-0032](adr/ADR-0032-retire-witness-over-root-cosignature.md)       | Retire witness-over-root cosignature            | **Accepted**              |
| [ADR-0033](adr/ADR-0033-checkpoint-quorum-cosignatures.md)             | Checkpoint-quorum co-signatures                 | **Accepted**              |

See [adr/README.md](adr/README.md) for the full index.

---

## 🔐 Understanding the Protocol

### How it works (architecture)

- **[Executive Summary](executive-summary.md)** — High level: one global tree, shard checkpoints, ledger chains
- **[Threat Model](threat-model.md)** — What adversaries we assume; what we prove
- **[Evidence Pack](court-evidence.md)** — Verification in adversarial settings (Daubert / Frye admissibility)

### Dataset provenance (AI training data)

- **[Dataset provenance overview](dataset-provenance.md)** — canonical summary of the implemented and draft layers, their guarantees and limits
- **[EU AI Act crosswalk](compliance/eu-ai-act-mapping.md)** — how committed fields map to training-data documentation duties, with honest limits
- **[ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md)** — record-keyed dataset manifests, the `olympus` CLI, and the Python SDK
- **[RFC-0000](rfcs/0000-content-addressed-dataset-commitments.md)** — content-addressed item commitments (draft): a rights holder computes the key from their own copy
- **[Similarity](rfcs/dataset-similarity.md)** / **[research](rfcs/dataset-proof-research.md)** — near-duplicate retrieval and private-proof work, outside v1
- **[External audit scope](audits/manifest-external-audit-scope.md)** — the crypto-audit + legal-memo gate before regulated reliance

### Operational guides

- **[Federation Runbook](federation.md)** — Multi-node setup, Tor hidden services, audit status
- **[Incident response](incident-response.md)** — Leaked keys, bad releases, compromised dependencies or accounts
- **[External audit scope: core](audits/core-external-audit-scope.md)** — draft brief for the independent v1.0 security audit
- **[SBT Deployment](sbt-deployment.md)** — Native Soulbound Tokens, issuance, verification
- **[Governance](governance.md)** — Decision-making, roles, security response

### Development & maintenance

- **[Coverage](coverage.md)** — Test coverage tracking (Rust + frontend)
- **[Release provenance](release-provenance.md)** — checksums, attestations, SBOMs, and verification levels
- **[Supply-chain vetting](supply-chain-vetting.md)** — `cargo-vet` baseline and follow-up scope
- **[C2PA bridge guardrails](c2pa-bridge.md)** — supplemental provenance import/export boundaries
- **[RFCs](rfcs/)** — proposed changes before they become ADRs
- **[../AGENTS.md](../AGENTS.md)** — Critical Invariants (read before modifying crypto)
- **[../SECURITY.md](../SECURITY.md)** — Coordinated vulnerability disclosure

---

## 🚀 Getting Started

**First time?** Start with [Executive Summary](executive-summary.md), then [Quick Start](quickstart.md).

**Auditor?** Read [Threat Model](threat-model.md), then [Evidence Pack](court-evidence.md).

**Operator?** Read [Quick Start](quickstart.md), then [Federation Runbook](federation.md) or [SBT Deployment](sbt-deployment.md).

**Contributor?** Read [../CONTRIBUTING.md](../CONTRIBUTING.md), then pick an [ADR](adr/) that touches the code you want to change.

---

## 🔗 Common Questions

**Q: How do I know this is tamper-proof?**  
A: [Threat Model](threat-model.md) (mitigations) + [Evidence Pack](court-evidence.md) (cryptographic proof).

**Q: Why are there so many docs?**  
A: Olympus is designed for high-stakes use (court, journalism, investigation). The docs prove that every design choice is intentional and auditable. See [Governance](governance.md) for why transparency matters.

**Q: Where's the code?**  
A: `../src-tauri/` (Tauri desktop app), `../crates/` (Rust crypto & prover), `../app/` (React frontend), `../proofs/zkvm/` (RISC Zero canonicalization guest).

**Q: How do I run the tests?**  
A: [Coverage](coverage.md) explains the test suite and how to run it locally.

**Q: I found a security issue.**  
A: See [../SECURITY.md](../SECURITY.md) for coordinated disclosure.

---

## 📚 Document Index

| Document                                           | Audience                   | Time   | Purpose                                                      |
| -------------------------------------------------- | -------------------------- | ------ | ------------------------------------------------------------ |
| [executive-summary.md](executive-summary.md)       | Everyone                   | 5 min  | What Olympus is and why                                      |
| [quickstart.md](quickstart.md)                     | Users, developers          | 15 min | Install or build                                             |
| [threat-model.md](threat-model.md)                 | Auditors, security         | 20 min | Adversaries and mitigations                                  |
| [governance.md](governance.md)                     | Contributors, maintainers  | 10 min | Decision-making and roles                                    |
| [court-evidence.md](court-evidence.md)             | Lawyers, judges, experts   | 30 min | Verification for litigation                                  |
| [checkpoint-history.md](checkpoint-history.md)     | Verifier authors           | 10 min | Published checkpoints and Bitcoin time, checked offline      |
| [federation.md](federation.md)                     | Operators                  | 20 min | Multi-node setup on Tor                                      |
| [sbt-deployment.md](sbt-deployment.md)             | Operators                  | 15 min | Credential issuance                                          |
| [key-rotation.md](key-rotation.md)                 | Operators                  | 15 min | Rotating signing keys and secrets                            |
| [backup-restore.md](backup-restore.md)             | Operators                  | 10 min | Backup inventory, restore order, and loss scenarios          |
| [coverage.md](coverage.md)                         | Developers                 | 10 min | Test coverage gates                                          |
| [supply-chain-vetting.md](supply-chain-vetting.md) | Maintainers, auditors      | 10 min | Dependency review baseline                                   |
| [landing-page.md](landing-page.md)                 | Maintainers                | 5 min  | What the public landing page claims, and how Pages serves it |
| [dataset-provenance.md](dataset-provenance.md) | Dataset providers, auditors | 15 min | Canonical dataset-provenance overview |
| [compliance/eu-ai-act-mapping.md](compliance/eu-ai-act-mapping.md) | Dataset providers, counsel | 15 min | Training-data commitment → AI Act crosswalk |
| [benchmarks/manifest-throughput.md](benchmarks/manifest-throughput.md) | Dataset engineers | 10 min | Manifest build/commit/proof costs |
| [benchmarks/slh-dsa-parameter-sets.md](benchmarks/slh-dsa-parameter-sets.md) | Crypto reviewers | 5 min | SLH-DSA 192s vs 256s bundle, credential and storage sizes |
| [../clients/cli/README.md](../clients/cli/README.md) | Dataset engineers | 10 min | Build, commit and prove dataset manifests |
| [adr/](adr/)                                       | Architects, crypto experts | varies | Protocol design decisions                                    |
| [plans/](plans/)                                   | Developers                 | varies | Live design references for in-flight work                    |
| [archive/](archive/)                               | Historians                 | varies | Shipped planning/handoff docs, kept as provenance            |
| [../CONTRIBUTING.md](../CONTRIBUTING.md)           | Contributors               | 10 min | How to submit PRs                                            |
| [MAINTAINERS.md](MAINTAINERS.md)                   | Contributors               | 5 min  | Roles and ladder                                             |
| [ONBOARDING.md](ONBOARDING.md)                     | New developers             | 20 min | Dev environment and first contribution                       |
| [ROADMAP.md](ROADMAP.md)                           | Everyone                   | 10 min | Direction and v1.0 milestones                                |
| [GRANTS.md](GRANTS.md)                             | Grant reviewers            | 10 min | Grant brief and reviewer framing                             |
| [DEMO.md](DEMO.md)                                 | Evaluators                 | 15 min | Desktop commit / verify walkthrough                          |
| [archive/build-week-2026/](archive/build-week-2026/) | Historians                 | varies | Archived Build Week 2026 submission documents                |
| [../AGENTS.md](../AGENTS.md)                       | Developers                 | 5 min  | Critical invariants                                          |
| [../SECURITY.md](../SECURITY.md)                   | Security researchers       | 5 min  | Coordinated disclosure                                       |

---

## v1.0 Release Status

See [../issues/1079](https://github.com/OlympusLedgerOrg/Olympus/issues/1079) for the full v1.0 release-readiness checklist.

**Hard gates (must-fix before v1.0):**

- Production Groth16 Phase 2 ceremony (3+ independent contributors)
- Anchoring hardening (RFC 3161 parsing, Rekor key pinning, OpenTimestamps upgrade)

**Quality gaps (should-fix):**

- Frontend coverage ratchet (coverage is measured; merge-blocking ratchet pending)
- ADRs for leaf hash, redaction, and quorum (all accepted ✅)

---

Last updated: 2026-11-29. For the latest, see [`docs/adr/README.md`](adr/README.md).
