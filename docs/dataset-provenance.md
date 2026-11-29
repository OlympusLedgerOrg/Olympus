# Dataset provenance with Olympus

Olympus can commit an AI training dataset to a ledger and let anyone verify,
offline and later, which records it contained, when, and how each record was
processed. This page is the entry point for ML teams, auditors, and compliance
reviewers. It links to the sources of truth rather than restating them.

## What it proves

| Claim | How |
|-------|-----|
| This dataset version existed by time T | The compact manifest document is committed to the ledger via `/ingest/files` and anchored; its BLAKE3 hash fixes the version ([ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md)) |
| Record X **is** in this version | Inclusion proof against `manifest_root` |
| Record X is **not** in this version | Exclusion proof against `manifest_root` (sound against a dishonest committer: the key path is fixed by `record_id`) |
| Each record was produced by parser P at version V with model hash M | Leaf hash binds `parser_id`, `canonical_parser_version`, `model_hash` ([ADR-0003](adr/0003-parser-version-leaf-domain-separator.md), [ADR-0004](adr/0004-model-hash-leaf-domain-separator.md)) |
| Version v2 was derived from v1 by a stated removal/addition set | `olympus diff` and `olympus link` check that v2 names its parent and that its diff summary matches the diff file (structure only). That each changed record really moved is shown by proving it against both versions ([quickstart §7](dataset-quickstart.md)) |
| The data never left your machine | Only the roots and a few-hundred-byte manifest are committed, regardless of dataset size |

One commit covers an arbitrarily large dataset because `manifest_root` is a
single SMT root.

## What it does not prove

State these plainly to buyers and auditors; the cryptography does not cover them.

- **Licensing, copyright, or consent.** Olympus proves *what* was in a dataset,
  not that you had the right to use it.
- **That the content is good, safe, or free of personal data.** A commitment
  binds bytes, not their quality.
- **That the committed data is what a model was actually trained on.** A
  provider could commit one dataset and train on another. Olympus makes the
  claim checkable and non-repudiable; it does not observe training.
- **That a takedown or erasure request was received or honoured.** An
  exclusion proof shows a record is absent from version V (for example under
  GDPR Art. 17, the end state), not the process that removed it.
- **Completeness of what you chose to commit.** Records you never hashed are
  simply absent.
- **Exclusion proofs about content, only about record identity.** "Record X is
  not in this version" is about the `record_id` you queried, not about
  near-duplicates. Similarity proofs are research only
  ([dataset-similarity RFC](rfcs/dataset-similarity.md)).

## Status of each piece

| Piece | Status |
|-------|--------|
| Manifest commitments, inclusion/exclusion proofs, version diffs | Implemented (ADR-0027, `crates/olympus-manifest`) |
| `olympus` CLI (`build`, `prove`, `verify`, `diff`, `link`, `hash`; `commit`/`fetch` need `--features server`) | Implemented (`clients/cli`) |
| Python verifier SDK (`clients/python`; install from the repo with `pip install ./clients/python`) | Implemented; verify-only, parity-tested against the Rust crate. Not confirmed as published on PyPI |
| Throughput | ~28k records/s single-threaded sealing; ~30 KB proofs ([measurements](benchmarks/manifest-throughput.md)) |
| EU AI Act training-data documentation crosswalk | A practical crosswalk for compliance review, not legal advice ([mapping](compliance/eu-ai-act-mapping.md)) |
| Private (zero-knowledge) membership proofs | Research prototype; measured ~20 s and ~13 MB per proof ([research](rfcs/dataset-proof-research.md)) |
| Production trust | **Pre-v1.** Preview builds use a single-contributor trusted setup; see the README's [Current status](../README.md#current-status) |

## Running a node without the desktop app

The embedded Axum server and Postgres can boot without the Tauri window using
the headless `olympus-server` binary (`src-tauri/src/bin/olympus-server.rs`).
[`headless-node.md`](headless-node.md) walks through building and starting it
on Linux and anchoring a manifest with `olympus commit` / `olympus fetch`. It is
a preview: the binary refuses `OLYMPUS_ENV=production` and is not a packaged
production daemon. For an external database see
[`external-postgresql-roles.md`](external-postgresql-roles.md).

## Where to go next

| I want to | Read |
|-----------|------|
| Understand the design | [ADR-0027](adr/ADR-0027-dataset-manifest-commitments.md), [RFC-0000](rfcs/0000-content-addressed-dataset-commitments.md) |
| Check performance | [`benchmarks/manifest-throughput.md`](benchmarks/manifest-throughput.md) |
| Map proofs to regulation | [`compliance/eu-ai-act-mapping.md`](compliance/eu-ai-act-mapping.md) |
| Try it: build, prove, and verify from the command line | [`dataset-quickstart.md`](dataset-quickstart.md); `olympus help` ([`clients/cli`](../clients/cli/src/main.rs)) |
| Verify a proof from Python | [`clients/python/README.md`](../clients/python/README.md) |
| Verify offline in Rust/JS | [`verifiers/`](../verifiers/) |
| Know what is trusted | [`threat-model.md`](threat-model.md) |
