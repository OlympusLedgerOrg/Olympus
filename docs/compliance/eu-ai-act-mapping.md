# Olympus proof bundles → EU AI Act training-data documentation

This note maps the fields Olympus commits and proves (ADR-0027 dataset
manifests and the RFC-0000 content-addressed draft; ADR-0003/0004/0005 leaf
provenance) to the training-data documentation obligations of
**Regulation (EU) 2024/1689 (the AI Act)**. It is a
practical crosswalk for a provider's legal/compliance review, not legal advice;
cite the regulation text for authoritative wording. The canonical overview,
including what each field does and does not name, is
[`dataset-provenance.md`](../reference/dataset-provenance.md).

## Two commitment layers

Olympus has two dataset-provenance layers. They differ in how a record is keyed
and therefore in what a verifier can check without trusting the provider.

| Layer | Keys records by | Status | What a verifier can check |
|---|---|---|---|
| **ADR-0027 dataset manifest** | A committer-chosen `record_id` inside a shard | Implemented: `crates/olympus-manifest`, the `olympus` CLI (builder) and Python SDK (verifier) | Inclusion/exclusion of a record the provider names, against the anchored `manifest_root` |
| **RFC-0000 content-addressed commitment** | BLAKE3 of the canonical item under a named canonicalization profile | Draft; exact P1 core in `olympus_manifest::content` | A rights holder derives the key from their own copy and checks exact membership/absence; per-occurrence provenance is a recorded (class C) statement |

The field table below is the ADR-0027 manifest schema. RFC-0000's
`item_commitment` carries the same provenance intent at item granularity:
`content_key` binds the canonicalization profile and content, `meta_root`
commits the source URI, licence, retrieval time and opt-out status (blinded per
occurrence), and the proposed header binds `parser_id` /
`canonical_parser_version` / `model_hash`. RFC-0000 is not yet signed,
ledger-committed or bundled, so it cannot discharge an obligation on its own
today.

## Why a cryptographic commitment helps

The AI Act's data-governance and technical-documentation duties are
*evidentiary*: a provider must be able to **show**, after the fact, which data it
committed to a training corpus, where it came from, and what processing it
underwent. An **anchored** Olympus `manifest_root` turns the **committed** part
of those claims into facts an auditor (or a market-surveillance authority) can
verify **independently and offline**: a
verifier establishes the expected root by hashing the anchored manifest document
and checks record proofs against it (`manifest_root == expected_root` in
`crates/olympus-manifest/src/proof.rs`) — there is no separate signature
primitive over the bare `manifest_root` itself; its authenticity comes from the
ledger anchor of the manifest blob. With that root a verifier can confirm that a
specific dataset version existed at a point in time, that a given record **is**
or **is not** part of it, and which parser and parser model produced it —
without trusting the provider's word or re-running the pipeline. It does **not**
establish that a model was trained on that version, and `model_hash` does **not**
identify the trained model.

## Field-level crosswalk

`DatasetManifest` and `RecordProofBundle` fields (see
`crates/olympus-manifest/src/lib.rs` and `…/proof.rs`):

| Olympus field | What it commits | AI Act obligation it supports |
|---|---|---|
| `manifest_root` | SMT root over every record in the dataset version | **Art. 11 + Annex IV §2(d)** (technical documentation: data requirements, provenance); **Art. 12** (automatic record-keeping / traceability) — a single verifiable anchor for "this is the exact **committed** dataset version", not for what a model was trained on. |
| `dataset_id`, `version`, `parent` | Stable dataset identity + declared version lineage | **Annex IV §2(d)** datasets used and their **provenance**; **Art. 10(2)** governance over successive data-processing versions; GPAI **Art. 53(1)(a)+(b)** training-content documentation across releases. `parent` is declarative and not ledger-enforced. |
| `created_at` + ledger anchor | Tamper-evident commitment time | **Art. 12** record-keeping over the lifecycle; `created_at` is declared, while the ledger anchor demonstrates *when* the committed version existed. |
| `metadata.parser_id`, `metadata.canonical_parser_version` | The exact parser/canonicalisation that produced each leaf (bound **into** every leaf, ADR-0003) | **Annex IV §2(c)/(d)** description of data-preparation/processing methodology; **Art. 10(2)(b)–(c)** data-preparation and assumptions. |
| `metadata.model_hash` | The **parser's model artifact** that produced the committed bytes — typically the model-weights hash (bound into every leaf, ADR-0004). It is **not** the model trained on the dataset. | **Annex IV §2(c)** description of data-preparation/processing methodology; **Art. 10(2)(b)** processing description. It does **not** support a training-data → resulting-model linkage claim. |
| `metadata.license`, `metadata.source` | Dataset-level declared licence + source. These are fields in the committed manifest blob, authenticated by its ledger anchor, but **not** folded into `manifest_root` or any leaf. | **Art. 10(2)(a)** design choices incl. data origin; **Art. 53(1)(c)** + the **Art. 53(1)(d)** duties, as the provider's dataset-level declaration. They are evidence for those duties, not the copyright policy or training-content summary themselves, and they are not per-record licence evidence. |
| `shards[].shard_root`, `shards[].record_count` | Per-shard subtree root + size | **Annex IV §2(d)** data characterisation; shard-level counts support aggregate characterisation, but they do **not** by themselves satisfy **Art. 10(3)** bias examination. |
| Inclusion proof (`ProofKind::Inclusion` + SMT existence) | "Record X **is** in dataset version V" | Responding to **Art. 10** data-quality/representativeness queries; substantiating **Art. 53(1)(d)** training-content claims about what the committed dataset contained. It does not show the model trained on that record. |
| Exclusion proof (`ProofKind::Exclusion` + SMT non-existence) | Cryptographically demonstrates "Record X **is not** in dataset version V" — sound non-membership against an adversarial committer | Operational/forensic evidence that the committed manifest **does not contain** the record: proving a flagged/copyrighted/PII record was **absent from the committed dataset version**. For **GDPR Art. 17** this is *evidence of exclusion* (the record is absent from version V); it is **not** proof that an erasure request was received or honoured — see Limits. |
| `diff` (`ManifestDiff`, `diff_root`) + version-link | "V2 = V1 − removed + added", per-record provable | **Art. 12** lifecycle record-keeping; **Art. 10(2)** governance of curation over time; evidences *removals* (e.g. takedowns) as absence from the later version — never as a ledger deletion — without re-publishing the whole set. |

## How an obligation is discharged, end to end

1. **Build + commit (provider).** `olympus build` hashes the training shards
   locally and seals a `DatasetManifest`; `olympus commit` anchors its
   `manifest_root` to an Olympus node. The parser triple (`parser_id`,
   `canonical_parser_version`, `model_hash`) is folded into every leaf.
   `license` and `source` are set at build time but travel only inside the
   committed blob, authenticated by its content hash.
2. **Document (Annex IV / Art. 53).** The compact manifest document — a few
   hundred bytes — is the artifact referenced in the technical documentation /
   GPAI training-content summary. It names the dataset, version, provenance, and
   `manifest_root`.
3. **Answer a query (auditor / authority).** Given a record (e.g. a specific
   copyrighted work or a data subject's record), the provider produces an
   inclusion **or** exclusion `RecordProofBundle` with `olympus prove`. The
   auditor verifies it offline with `olympus verify` against the anchored
   `manifest_root` — no access to the full dataset required, preserving
   confidentiality of the rest of the corpus.
4. **Show curation (Art. 12 / Art. 10).** For a later version, the provider
   produces the `ManifestDiff` and version-link; the auditor confirms with
   `olympus link` that the new version names the documented parent and that its
   diff summary matches the diff file. `link` is structural only: to confirm that
   each listed record was really added or removed, the auditor also checks an
   inclusion proof against one version and an exclusion proof against the other
   (see [`dataset-quickstart.md`](../guides/dataset-quickstart.md) §7).

The RFC-0000 variant replaces step 1's record IDs with content keys: the
provider builds a content-addressed tree and the rights holder derives a query
key from their own copy. Steps 2–4 then rest on a signed header instead of the
manifest blob, but that header and its ledger binding are still specification
(RFC-0000 §6–§7), so the ADR-0027 path is the one available for a regulated
submission today.

## Limits / honest scoping

- Olympus proves **what was committed**, not that the committed hashes faithfully
  represent the real files — that binding is established at hashing time, on the
  provider's machine, which is why `olympus build` hashes the bytes locally and
  the node re-hashes on commit. The commitment is only as honest as the inputs
  at first hash.
- `metadata.model_hash` is **producer** provenance: the parser's model artifact,
  not the model trained on the dataset. To associate a dataset version with its
  resulting model, document that link separately (model card, signed statement,
  or another artifact); do not cite `model_hash` for it.
- `metadata.license` and `metadata.source` are **dataset-level** declarations in
  the anchored manifest blob. A record proof does not cover them, and ADR-0027
  cannot bind a per-record licence. Per-occurrence licensing exists only in the
  RFC-0000 draft (`meta_root`), which is not implemented.
- Exclusion proofs are **shard-scoped** (sound for "record X ∉ shard S");
  dataset-wide exclusion is the conjunction over the manifest's shard list.
- An exclusion proof attests only that the record is **absent from the committed
  manifest** — it is forensic evidence of non-membership, not evidence that any
  upstream deletion/erasure request was received, authorised, or honoured. The
  SMT cannot attest to out-of-band requests or to policy/process compliance; for
  GDPR Art. 17 it shows the *end state* (record excluded from version V), and the
  request/decision trail must be documented separately.
- RFC-0000's claimant-computable keys, per-occurrence provenance and similarity
  index are a **draft**, with only the exact P1 layer in the library: no signed
  header, no ledger commit, no bundle, and no non-Rust verifier. Do not cite it
  as an available control yet.
- This crosswalk references AI Act articles by number for navigation; binding
  interpretation (including delegated/implementing acts and the GPAI Code of
  Practice) should be confirmed with counsel. The **external audit + legal memo**
  (see `docs/audits/manifest-external-audit-scope.md`) is the gate before relying
  on these mappings in a regulated submission.
