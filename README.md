# Olympus

Olympus is a verifiable ledger for records that must hold up under challenge: **AI training datasets** and sensitive documents.

For **training-data provenance**, it lets a lab commit a dataset of any size with one small commitment, then prove later which records it contained, when, and how each was processed. Verification works offline. Start with [`docs/dataset-provenance.md`](docs/dataset-provenance.md), including its list of what Olympus does *not* prove (licensing, consent, what a model was actually trained on).

For **documents**, it helps organizations prove three things about a record:

1. the document existed at a specific time,
2. the document was not altered, and
3. any redactions were made honestly.

The file stays on your machine. Olympus publishes cryptographic proof, not the original document. That makes it useful when the record may be leaked, disputed, or challenged later in court, by auditors, or by outside reviewers.

If you want the short version: Olympus is built for situations where "trust me" is not enough.

If you want it without the README: **<https://olympusledgerorg.github.io/Olympus/>** — the same four claims on one page, written for people evaluating Olympus rather than building it.

---

## Why Olympus

Four things have to be true before a document holds up under challenge. You can show it existed at a given time. You can show it has not been edited since. You can show that whatever was blacked out was blacked out honestly. And someone else can check all of that for themselves — years later, on their own computer, without asking you or anyone else for permission.

Most tools deliver one of the four.

| Tool | What it covers | What it leaves out |
|------|----------------|--------------------|
| **SecureDrop** | Receives leaked documents | Does not prove authenticity, timing, or tamper status |
| **OpenTimestamps** | Proves a document existed at a point in time | No redaction proof; no proof the record belongs to an official set; no independent operators |
| **Sigstore / Rekor** | Public transparency log | Built for software, not documents; requires network access |
| **C2PA** | Captures provenance at creation time | Does not help with documents that already exist |
| **Arweave / Filecoin** | Distributed storage | Cannot be checked without going online; not redaction-aware |

Olympus covers all four in one workflow. When external anchoring is
configured, it also writes its proofs into Bitcoin and into public,
append-only logs, so those timestamps do not rest on Olympus being
trusted — those systems become part of the proof chain rather than a
substitute for it. Checkpoint history claims are anchored claims: a
consistency proof shows a later checkpoint extends the anchor a
verifier pinned, and a verdict without a named anchor is reported
UNANCHORED, never VALID (ADR-0049). Independent operators can also
witness a checkpoint by co-signing it (ADR-0051): quorum attests that
M pinned operators saw the statement, never substitutes for the
consistency anchor, and only anchored plus witness-satisfied earns
`VALID_WITNESSED`.

---

## Who it's for

Olympus is most useful if you are one of these:

| I am a... | Start with |
|-----------|-----------|
| ML engineer, data lead, or AI-compliance reviewer | [`docs/dataset-provenance.md`](docs/dataset-provenance.md) → [`ADR-0027`](docs/adr/ADR-0027-dataset-manifest-commitments.md) → [`docs/compliance/eu-ai-act-mapping.md`](docs/compliance/eu-ai-act-mapping.md) |
| Journalist or investigator | [`docs/court-evidence.md`](docs/court-evidence.md) |
| Lawyer or expert witness | [`docs/court-evidence.md`](docs/court-evidence.md) → [`verifiers/`](verifiers/) |
| Grant reviewer or outside evaluator | [`GRANTS.md`](docs/GRANTS.md) → [`DEMO.md`](docs/DEMO.md) |
| Security auditor | [`docs/audits/2026-07-26-security-audit-report-v6.md`](docs/audits/2026-07-26-security-audit-report-v6.md) → [`docs/threat-model.md`](docs/threat-model.md) |
| Developer or contributor | [`docs/quickstart.md`](docs/quickstart.md) → [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| ZK reviewer | [`proofs/zkvm/`](proofs/zkvm/) → [`src-tauri/src/api/zk/`](src-tauri/src/api/zk/) |
| AI dataset provider or rights holder | [`docs/compliance/eu-ai-act-mapping.md`](docs/compliance/eu-ai-act-mapping.md) → [`docs/adr/ADR-0027-dataset-manifest-commitments.md`](docs/adr/ADR-0027-dataset-manifest-commitments.md) |

---

## What Olympus does

For training datasets:

- **Commits a dataset of any size with one small commitment**, so a lab can later prove which records a dataset version contained, and which parser and model produced each one
- **Proves a record is in, or is not in, a dataset version** with inclusion and exclusion proofs that anyone can check offline
- **Links dataset versions** so removals and additions between releases are provable

For documents:

- **Proves a document existed** by a specific moment in time when external anchoring is configured (Bitcoin, a public transparency log, accredited timestamping); signer-claimed timestamps alone are labelled claimed-time
- **Proves the document was not altered** because any change produces a different cryptographic proof
- **Proves redactions were honest** without revealing the redacted content
- **Keeps the original document local** so only the proof leaves your machine
- **Runs without a trusted server** so rewriting history after a verifier's pinned anchor is detectable; a fork shown to a fresh verifier before its anchor is not excluded, which is why verdicts name their anchor
- **Works offline for verification** so third parties can check evidence later without needing a live service
- **Fits court-oriented workflows** where the verification path matters as much as the record itself
- **Lets anyone run a node** — the more independent operators there are, the harder the system is to pressure

You don't have to trust us. You can be us.

---

## AI training-dataset provenance

Olympus also commits **AI training datasets**, not only single documents. A
dataset version is sealed into a *dataset manifest* whose `manifest_root` is the
global root of the existing 256-level SMT over every record; `parser_id`,
`canonical_parser_version` and `model_hash` are bound into each leaf, so the
parser and the parser's model artifact that produced a version are part of the
commitment (ADR-0027; ADR-0003/0004/0005). `model_hash` names that producer
model — not the model trained on the dataset — and `license`/`source` are
dataset-level fields in the anchored manifest blob, not in the tree. One small
manifest blob anchors millions of records, and a record-level **inclusion** or
**exclusion** proof verifies offline against the anchored root.

Canonical overview, including guarantees and limits:
[`docs/dataset-provenance.md`](docs/dataset-provenance.md).

- **Build and verify:** the `olympus` CLI ([`clients/cli`](clients/cli)) builds
  manifests and verifies proofs; the Python SDK ([`clients/python`](clients/python))
  re-verifies the same layout and can scan or commit from a pipeline. Neither
  needs the desktop app.
- **Rights-holder queries:** [RFC-0000](docs/rfcs/0000-content-addressed-dataset-commitments.md)
  proposes content-addressed item keys, so a rights holder can compute the key
  from their own copy and check exact membership or absence. It is a draft: the
  Rust `olympus-manifest` library holds the exact P1 core, and signed headers,
  ledger-committed bundles and non-Rust verifiers are not implemented.
- **Regulatory mapping:** the [EU AI Act training-data crosswalk](docs/compliance/eu-ai-act-mapping.md)
  maps the committed fields to Art. 10/11/12, GPAI Art. 53 and Annex IV duties,
  and states the limits of each claim.

It proves what was **committed** — not that the committed hashes faithfully
represent the source files, and not which data a model actually trained on.

---

## Current status

Olympus is in active development at `v0.10`.

- The desktop app is live, and downloadable as a **preview build** (see [Download](#download) below).
- The core ledger and cryptographic proof system are live.
- The remaining pre-launch milestones are federation, so that several independent nodes cross-check each other's checkpoints and no single operator can rewrite history unnoticed, and an independent third-party security audit. Production builds are gated on them. There is no trusted-setup ceremony: Olympus no longer uses Groth16 ([ADR-0045](docs/adr/ADR-0045-leave-groth16.md)).

This repository is intentionally **pre-v1**. In practice, that means development and review are active, but the system is still gated until that work is complete. See [`ROADMAP.md`](docs/ROADMAP.md).

---

## Download

Preview builds are available for Windows, macOS, and Linux:

**[Download the latest preview →](https://github.com/OlympusLedgerOrg/Olympus/releases)**

> **Preview builds are not production software.** They have not been through
> the independent audit, and they are unsigned — expect a SmartScreen warning on
> Windows and a Gatekeeper block on macOS. The release page has the exact
> commands. Records committed with a preview build are disposable.

A preview installs as **Olympus Ledger Preview**, with its own data directory,
so it will not collide with a production build you install later. Production
builds ship at v1, after the milestones described above.

Prefer to build it yourself? See [`docs/quickstart.md`](docs/quickstart.md).

---

## OpenAI Build Week 2026

Olympus predates the July 13, 2026 submission window. The submission documents are archived in [`docs/archive/build-week-2026/`](docs/archive/build-week-2026/) — start with [`BUILD_WEEK.md`](docs/archive/build-week-2026/BUILD_WEEK.md) for the eligibility boundary. The judge-demo binary and its walkthrough have been retired; the desktop walkthrough in [`docs/DEMO.md`](docs/DEMO.md) is the current evaluation path.

---

## Trust & threat model

Olympus is honest about what it protects and what it doesn't.

It defends against: malicious record alteration, tampered timestamps, forked checkpoint history after a pinned anchor, and operators who can't be fully trusted.

It does not promise: that all relevant records were submitted, that submitted content is confidential, or that the system remains available if the operator goes offline.

Full details: [`docs/threat-model.md`](docs/threat-model.md)

---

## Licensing

Apache 2.0. Everything is open source — the protocol, the cryptographic circuits, the storage layer, the verification tools, and the desktop application. See [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).

---

## For developers, auditors, and contributors

Olympus is designed to be audit-friendly, and external review is encouraged.

| What you want | Where to go |
|------|------|
| Every document, organized by audience | [`docs/README.md`](docs/README.md) — the documentation index |
| Build and run it from source | [`docs/quickstart.md`](docs/quickstart.md) |
| Day-to-day development workflows | [`docs/development.md`](docs/development.md) |
| How Olympus is architected | [`docs/architecture.md`](docs/architecture.md) |
| Threat model, for auditors and policymakers | [`docs/threat-model.md`](docs/threat-model.md) |
| Latest security audit (July–August 2026 — V6) | [`docs/audits/2026-07-26-security-audit-report-v6.md`](docs/audits/2026-07-26-security-audit-report-v6.md) |
| Prior audit rounds | [`V5`](docs/audits/archive/SECURITY_AUDIT_REPORT_V5.md) · archived: [`V1`](docs/audits/archive/SECURITY_AUDIT_REPORT.md), [`V2`](docs/audits/archive/SECURITY_AUDIT_REPORT_V2.md), [`V3`](docs/audits/archive/SECURITY_AUDIT_REPORT_V3.md), [`V4`](docs/audits/archive/SECURITY_AUDIT_REPORT_V4.md) |
| Reporting a vulnerability | [`SECURITY.md`](SECURITY.md) |
| Court and evidence workflows | [`docs/court-evidence.md`](docs/court-evidence.md) |
| The RISC Zero canonicalization guest | [`proofs/README.md`](proofs/README.md) |
| Offline verification in Rust and JavaScript | [`verifiers/`](verifiers/) |

---

## Community & Governance

Olympus is open to contributors and is actively growing its maintainer pool.

| Topic | Document |
|-------|----------|
| How to contribute (DCO sign-off) | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| Expected behavior & enforcement | [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |
| Who maintains what & the contributor ladder | [`MAINTAINERS.md`](docs/MAINTAINERS.md) |
| How decisions are made, voted, and released | [`docs/governance.md`](docs/governance.md) |
| Proposing substantial changes | [`docs/rfcs/README.md`](docs/rfcs/README.md) |
| Where the project is headed | [`ROADMAP.md`](docs/ROADMAP.md) |
| Reporting a vulnerability | [`SECURITY.md`](SECURITY.md) |

Interested in a maintainer role? See
[Becoming a maintainer](docs/MAINTAINERS.md#becoming-a-maintainer).
