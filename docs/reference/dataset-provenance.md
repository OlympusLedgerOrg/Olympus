# Dataset provenance (AI training data)

Canonical overview of how Olympus commits an AI training dataset, what the
commitment proves, and what it does not. It covers both layers and points to the
normative documents rather than restating their wire formats.

- **ADR-0027 dataset manifests** — implemented. Record-keyed commitments, the
  `olympus` CLI and the Python SDK.
- **RFC-0000 content-addressed commitments** — draft. Item-keyed commitments
  with an exact P1 core in the Rust `olympus-manifest` library.

Neither layer changes a ledger hash, a migration, or a ceremony artifact.
ADR-0027 reuses the existing 256-level SMT and ledger anchoring; RFC-0000
proposes a separate content-addressed BLAKE3 tree and a future ledger commit.

## Status at a glance

| Capability                                                                   | Layer              | Status                                                                                                                                                            |
| ---------------------------------------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build a manifest over records, commit its blob, prove inclusion/exclusion    | ADR-0027           | **Implemented**: `olympus` CLI builds and proves; Python SDK verifies, scans and commits                                                                          |
| Incremental `v2 = v1 − removed + added` with a structural version link       | ADR-0027           | **Implemented**; the link is declarative, not ledger-enforced                                                                                                     |
| Record-level proofs verifiable offline against the anchored `manifest_root`  | ADR-0027           | **Implemented** (Rust and Python)                                                                                                                                 |
| Content-addressed item keys computed by a rights holder                      | RFC-0000           | **Draft**: exact P1 core in `olympus_manifest::content`                                                                                                           |
| Canonicalization profiles, item commitments, blinded per-occurrence metadata | RFC-0000           | **Draft**: P1 core (`bytes/raw`, `text/utf8-nfc`)                                                                                                                 |
| M1-open membership, N1 absence, MD1 disclosure; D1/D2 version composition    | RFC-0000           | **Draft**: M1-open/N1/MD1 implemented; D1/D2 specification only; some required negative vectors unpublished                                                       |
| Signed header, ledger commit, sidecar persistence, bundles                   | RFC-0000           | **Specification only**                                                                                                                                            |
| Extraction table and MD1's extraction check                                  | RFC-0000           | **Implemented**: `ExtractionEntry` is digested into `global_root`; `verify_md1` rejects an entry whose `extraction_index` is outside the table                    |
| `uri-sanitize/1` normalizer                                                  | RFC-0000           | **Specification only**: metadata is committed as already-sanitized; no sanitizer ships                                                                            |
| Near-duplicate retrieval (M2/N2) and similarity index                        | RFC-0000 companion | **Research only**                                                                                                                                                 |
| JavaScript or Python verifier for content-addressed proofs                   | RFC-0000           | **Not implemented**; Rust is the only dataset verifier today                                                                                                      |
| `olympus` CLI                                                                | ADR-0027           | **Implemented**: `build`, `prove`, `verify`, `diff`, `link`, `hash`; `commit`/`fetch` need `--features server`                                                    |
| Python verifier SDK                                                          | ADR-0027           | **Implemented**: verify-only, parity-tested against the Rust crate; install from the repo with `pip install ./clients/python`; not confirmed as published on PyPI |
| Throughput                                                                   | ADR-0027           | **Measured**: ~28k records/s single-threaded sealing; ~30 KB proofs ([measurements](../benchmarks/manifest-throughput.md))                                           |
| EU AI Act training-data documentation crosswalk                              | —                  | A practical crosswalk for compliance review, not legal advice ([mapping](../compliance/eu-ai-act-mapping.md))                                                        |
| Private (zero-knowledge) membership proofs                                   | RFC-0000 companion | **Research only**: ~20 s and ~13 MB per proof ([research](../rfcs/dataset-proof-research.md))                                                                        |
| Production trust                                                             | —                  | **Pre-v1**: preview builds use a single-contributor trusted setup; see the README's [Current status](../../README.md#current-status)                                 |

## What the provenance fields mean

ADR-0027 folds three strings into **every leaf** through the canonical
`leaf_hash` (ADR-0003/0004/0005). The rest of the manifest is committed by the
blob's content hash.

| Field                                 | Where it is committed            | Meaning                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `parser_id`                           | Folded into every leaf           | Parser identity, conventionally `<name>@<version>` (e.g. `docling@2.3.1`).                                                                                                                                                                                                                                                                                                               |
| `canonical_parser_version`            | Folded into every leaf           | The operator-declared canonicalization version used to produce the record.                                                                                                                                                                                                                                                                                                               |
| `model_hash`                          | Folded into every leaf           | The **parser's model artifact** that produced the committed bytes — typically a content hash of the model weights, e.g. `blake3:<hex>`. An opaque UTF-8 tag: `seal` rejects an empty value, and the ledger's leaf writer rejects NUL bytes in all three provenance strings. The node stores a manifest blob as opaque bytes, so it does not re-check this field — only the builder does. |
| `license`                             | Manifest blob only               | Dataset-level declared licence (SPDX-style identifier or text). Tamper-evident through the blob's ledger anchor; **not** folded into `manifest_root` or any leaf.                                                                                                                                                                                                                        |
| `source`                              | Manifest blob only               | Dataset-level declared source or source-of-truth description. Same binding as `license`.                                                                                                                                                                                                                                                                                                 |
| `dataset_id`, `version`, `created_at` | Manifest blob and proof context  | Dataset identity, version and declared creation time. `created_at` is descriptive; the ledger anchor of the blob is the authoritative time.                                                                                                                                                                                                                                              |
| `parent`, `diff_root`                 | Manifest blob                    | Declared version lineage and change-set commitment. Not enforced by the node.                                                                                                                                                                                                                                                                                                            |
| `shard_id` (ledger shard)             | Folded into every leaf           | The ADR-0005 ledger shard used to group records, key leaves and build per-shard roots.                                                                                                                                                                                                                                                                                                   |
| `manifest_root`                       | Manifest blob; checked by proofs | Global root of the 256-level SMT over every record in the version.                                                                                                                                                                                                                                                                                                                       |

### `model_hash` is the producer model, not the trained model

`model_hash` identifies the model inside the parser that **generated the
committed content** — for example the OCR or layout weights that turned a source
file into the record. It does **not** identify the model trained on the dataset.
ADR-0004 exists because two runs of the same parser binary with different
weights otherwise produce identical leaf hashes.

Linking a dataset version to the resulting trained model is a separate claim.
Document it with a model card, a signed statement, or another artefact outside
this commitment. The AI Act mapping must not present `model_hash` as that link.

### `license` and `source` are blob-bound, not leaf-bound

`DatasetManifest.metadata.license` and `.source` are serialized into the
canonical manifest bytes. The blob's BLAKE3 `content_hash` is what
`/ingest/files` commits and anchors, so those fields are tamper-evident **as part
of the blob**. They are not inputs to `leaf_hash`, and they are not covered by a
record inclusion or exclusion proof.

Consequences:

- The declaration is **dataset-level**, not per record.
- A verifier who trusts a record proof has not thereby checked the licence or
  source; they must fetch the anchored manifest blob and verify its
  `content_hash` against the ledger.
- Per-occurrence licensing is only proposed by RFC-0000 through the blinded
  `meta_root` (draft, not implemented). ADR-0027 cannot prove a per-record
  licence.

## Guarantees

### ADR-0027 dataset manifests (implemented)

- **Inclusion.** A record's key is derived from `(shard_id, record_type,
record_id, version)`; an inclusion proof folds the leaf to `manifest_root`.
  The leaf hash binds the parser triple, so a proof for a leaf with different
  provenance is rejected.
- **Exclusion.** Non-membership is sound against an adversarial committer within
  a shard: the key path is fixed by the record identity and the empty-leaf
  sentinel cannot be forged.
- **Authenticity of the root.** There is no standalone signature over
  `manifest_root`. A verifier establishes the expected root by hashing the
  ledger-anchored manifest blob and checking that its `content_hash` is the
  committed one. The root is only as trustworthy as that anchor. One command
  does both offline: `olympus verify <ledger-proof.json> --manifest <blob> --authority-key <x>,<y>`;
  a node is needed only to fetch the proof.
- **Version link.** `parent` + `diff_root` give a structural link. The
  record-level guarantee is on demand: each removed record has an inclusion
  proof in the parent and an exclusion proof in the child; each added record,
  the reverse.
- **Scope.** Exclusion is shard-scoped. Dataset-wide exclusion is the
  conjunction over the manifest's shard list.
- **A version existed by time T.** The compact manifest blob is committed through
  `/ingest/files` and anchored in the ledger; its BLAKE3 `content_hash` fixes the
  version. `created_at` is descriptive — the anchor is the authoritative time.
- **The data stays local.** Only the roots, the proofs and the few-hundred-byte
  manifest are committed, regardless of dataset size. One commit covers an
  arbitrarily large dataset because `manifest_root` is a single SMT root.

### RFC-0000 content-addressed commitments (draft)

RFC-0000 defines three guarantee classes. Only the exact layer has code today.

| Class                       | Statement                                                                                                                            | What it establishes                                                                                                                                                                                                                           |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **A — commitment**          | M1-open membership and N1 absence under a selected canonicalization profile; D1/D2 compose them across versions (specification only) | Exact membership or absence in the committed set, for a key the claimant can derive independently.                                                                                                                                            |
| **B — candidate retrieval** | Similarity M2/N2 over fingerprint bands                                                                                              | A candidate whose fingerprint is within a threshold — approximate retrieval, not proof of copying. Research only.                                                                                                                             |
| **C — recorded statements** | MD1 selective metadata disclosure                                                                                                    | What the committer **recorded** about one occurrence (source, licence, retrieval time, opt-out). Attributable to the committer; the signed header that would carry that attribution is not implemented. Not proof that the statement is true. |

The exact P1 core implements the item tree, global root and M1-open/N1/MD1
proofs; D1/D2 version composition is specification only. Class B, the signed
header, the ledger binding and the bundle format are not implemented. A class C
answer is evidence, not a compliance conclusion.

## Limits

**Trust boundary**

- Olympus proves **what was committed**, not that the committed hashes
  faithfully represent the source files. That binding is established at hashing
  time on the provider's machine; the node re-hashes the manifest blob it
  receives, not the original corpus.
- ADR-0027 reuses the ledger's anchoring but does not extend its trust
  boundary. RFC-0000 proposes the same, and its ledger anchoring is not
  implemented.
- `model_hash` is producer provenance. It says nothing about the model trained
  on the dataset.
- `license` and `source` are dataset-level and blob-bound. They are not
  per-record, and a record proof does not cover them.
- It does not establish that you had the right to use the data: licensing,
  copyright and consent are outside the commitment.
- It does not establish that the content is accurate, safe or free of personal
  data. A commitment binds bytes, not their quality.

**Scope and completeness**

- Exclusion is shard-scoped; dataset-wide absence requires all shards.
- An exclusion proof shows absence from the committed version. It is not
  evidence that a takedown or erasure request was received, authorised, or
  honoured. The request trail must be documented separately (GDPR Art. 17
  evidence is the end state, not the process).
- RFC-0000's `meta_root` cannot prove completeness on its own. A committer could
  build it over fewer entries than `occurrence_count`; a full rebuild or a
  sampled audit is required before relying on the absence of an undisclosed
  source.
- The ledger has no leaf-delete or tombstone path. "Removed" means absent from a
  later dataset version, never deleted from the ledger.
- Records you never hashed are simply absent; completeness is always of the set
  you chose to commit.
- Version lineage is declarative in ADR-0027. The node does not enforce
  `parent`, and the ledger has no authenticated parent-to-children index, so a
  version chain cannot prove the absence of a sibling fork. RFC-0000 §10 states
  the same limit for its proposed header.

**Draft status**

- RFC-0000 has no signed header, no ledger commit, no bundle framing and no
  cross-language verifier. Do not cite it as an available control.
- Only the compact exact-proof vectors are published; the required MD1 and
  header-substitution negative cases are not. The Rust tests replay the compact
  vectors.
- The RFC's context strings and byte layouts may change before acceptance.

**Metadata privacy (RFC-0000)**

- Source URIs, licence strings and retrieval times can contain personal data,
  credentials, private hostnames, or collection details. They are committed,
  not published: only `meta_root` enters the commitment.
- The proposed `uri-sanitize/1` is a floor, not a guarantee. Secrets in a path
  segment or an unlisted query parameter pass through; remove them before
  extraction or omit the URI.
- Blinders are secret witness material. Losing one makes that entry's disclosure
  impossible for ever, without invalidating `meta_root` or any proof.
- In the design, the sidecar holds the metadata and blinders. Losing it
  prevents disclosures and rebuilds; it does not change a root that is already
  committed. Sidecar persistence is not implemented.

**Similarity (research)**

- An M2/N2 result is about the committed index, not the dataset. A segment
  omitted from the index, or filed under the wrong band, is not covered.
- Detection probabilities depend on measured recall and precision on real
  corpora; the defaults are not yet validated. Do not present a similarity hit
  as proof of copying.
- An exclusion proof is about the `record_id` you queried, not about
  near-duplicates or the content behind it.

## Verifying a claim

**ADR-0027 record proof**

1. Fetch the anchored manifest blob and the ledger proof for its `content_hash`
   (`olympus fetch --hash <content_hash> --server <url>`), then bind them
   offline: `olympus verify <ledger-proof.json> --manifest <blob> --authority-key <x>,<y>`. The command
   recomputes BLAKE3 over the blob and refuses it unless the digest equals the
   proof's `content_hash` — a field the snapshot signature covers — before it
   reports the manifest root. The Python SDK performs the same check as
   `bind_manifest(proof, blob)` and raises `BindingError` on a mismatch.
2. Read `manifest_root` from that authenticated blob.
3. Verify the `RecordProofBundle` against that root. The proof re-derives the
   key from `(shard_id, record_id, record_version)` and folds the SMT path, so
   a proof cannot be relabelled to another record. It does not cover the
   dataset name or version: those are trustworthy only because step 1
   authenticated the manifest blob they are read from, and `olympus verify
   --proof`, which skips step 1, prints them as unauthenticated. Take `record_id`
   from the index, not from the file name: `olympus build` uses the POSIX path
   relative to `--data`, so with `--shard-from-subdir` the shard name is part of
   the id (`train/doc-1.txt`, not `doc-1.txt`).
4. Check the proof's `kind` and the record's provenance triple. For licence or
   source, read them from the authenticated blob — the proof does not cover
   them.

**RFC-0000 exact proof (when the header lands)**

1. Authenticate the signed header and recompute `global_root` from its fields;
   confirm the intended `dataset_id`, `version` and profile table.
2. Derive the query key from the claimant's own copy and the named
   canonicalization profile.
3. Fold the M1-open or N1 body to `item_root` and then `global_root`.
4. For MD1, additionally fold the blinded metadata entry to the `meta_root`
   opened by the item commitment, with the shape derived from `(j, n)`.

## Reproducing the checks

The ADR-0027 checks run offline against a two-shard fixture; no node is needed.
The fixture pins `--created-at`, so the roots and the blob hash are fixed
values a reader can compare against, not placeholders. Build the client once
(`cargo build --locked --manifest-path clients/cli/Cargo.toml`, then use
`clients/cli/target/debug/olympus` or `cargo install --locked --path clients/cli`),
and run everything below from an empty directory:

```bash
mkdir -p data/train data/eval
printf 'alpha record\n' > data/train/doc-1.txt
printf 'beta record\n'  > data/train/doc-2.txt
printf 'gamma record\n' > data/eval/doc-3.txt

olympus build --data ./data --dataset-id acme-corpus --version 1 \
  --shard-from-subdir --parser-id docling@2.3.1 --parser-version v1 \
  --model-hash blake3:aaaa1111 --license CC-BY-4.0 \
  --source https://example.org/src --created-at 1700000000 \
  --out m1.json --index i1.json
#   records:       3
#   shards:        2
#   manifest_root: c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee
#   manifest blob: m1.json  (sha = blake3:964ec1bf36bb8617e3598c7e0e3f6c880fde08d79b21736b1381b3057a94945f)
```

**Step 1 is a hash equality.** `olympus hash m1.json` re-reads the bytes on disk
and prints the same digest with the byte length (`964ec1bf…  640  m1.json`).
That is the `blake3::hash(&bytes)` the node computes for `/ingest/files`
(`src-tauri/src/api/ingest/files/route.rs`), so comparing it with the ledger
record is the whole of the blob↔anchor check. Fetching the ledger proof needs a
node, but binding it to a blob does not: `olympus verify <ledger-proof.json>
--manifest m1.json --authority-key <x>,<y>` (the pinned ledger authority
public key, obtained out of band; the bundle-embedded key is never trusted)
refuses the manifest unless its BLAKE3 equals the proof's
`content_hash`, and only then reports `manifest_root`. Everything below needs
no node at all.

**Record ids come from the index.** `i1.json` holds `train/doc-1.txt`,
`train/doc-2.txt` and `eval/doc-3.txt`. A bare `doc-1.txt` is not an id, and
`--kind auto` refuses it instead of answering a different question — it names
the id it found, or the shard that holds it:

```bash
olympus prove --manifest m1.json --index i1.json --shard train \
  --record train/doc-1.txt --out p_in.json
olympus verify --proof p_in.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee
# VALID INCLUSION: train/doc-1.txt is committed in anchored root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee (manifest file claims dataset 'acme-corpus' v1, not authenticated)

olympus prove --manifest m1.json --index i1.json --shard train \
  --record train/doc-9.txt --out p_ex.json
olympus verify --proof p_ex.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee
# VALID EXCLUSION: train/doc-9.txt is absent from anchored root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee (manifest file claims dataset 'acme-corpus' v1, not authenticated)

# a basename is refused, not answered with an exclusion proof
olympus prove --manifest m1.json --index i1.json --shard train --record doc-1.txt
# error: record "doc-1.txt" is not an id in shard "train"; the index has
# "train/doc-1.txt" in shard "train" (ids must match the index exactly;
# --kind exclusion proves absence anyway)
# exit 1
```

The CLI prints `<shard>/<record_id>` once, even though the id already begins
with the shard. `train/doc-9.txt` above is genuinely absent, so it still gets an
exclusion proof; `--kind exclusion` forces one for an id that has a basename
match. `--kind auto` refuses the same way for the right id under the wrong
`--shard`, and for a shard the index does not have. The Python SDK reaches the
same verdicts from the same two files:

```python
import json
from olympus_manifest import verify
root = bytes.fromhex(json.load(open("m1.json"))["manifest_root"])
for f in ("p_in.json", "p_ex.json"):
    print(f, verify(json.load(open(f)), root).is_valid)   # True True
```

**The proof is bound to the record, the version and the provenance triple.**
The relabelled bundles are the same two proofs with one field rewritten:

```python
import json
for src, dst, rid in (("p_in.json", "p_in_relabelled.json", "train/doc-2.txt"),
                      ("p_ex.json", "p_ex_relabelled.json", "train/doc-1.txt")):
    b = json.load(open(src))
    b["record_id"] = rid
    json.dump(b, open(dst, "w"))
```

```bash
# the same fixture with different parser-model weights
olympus build --data ./data --dataset-id acme-corpus --version 1 \
  --shard-from-subdir --parser-id docling@2.3.1 --parser-version v1 \
  --model-hash blake3:bbbb2222 --license CC-BY-4.0 \
  --source https://example.org/src --created-at 1700000000 \
  --out m1_other_model.json --index i1_other_model.json

olympus verify --proof p_in_relabelled.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   # INVALID INCLUSION: KeyMismatch    (exit 1)
olympus verify --proof p_ex_relabelled.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   # INVALID EXCLUSION: KeyMismatch    (exit 1)
olympus verify --proof p_in.json --manifest m1_other_model.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee  # INVALID INCLUSION: LabelMismatch (provenance triple)   (exit 1)
olympus verify --proof p_in.json --manifest m1.json              # UNANCHORED INCLUSION: … manifest_root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee is unauthenticated … (exit 3)
```

`m1_other_model.json` above is the same fixture with `--model-hash
blake3:bbbb2222`, and its `manifest_root` is
`1e68669b94bab12c413db0b3a178d81e6d7cb72e67696f3a577db85953720a39`: the
leaf-binding guarantee shows up as a different root, so the old proof no longer
folds to it.

**`license` and `source` do not move the root.** Rebuilding the same records
with a different licence and source keeps `manifest_root`, changes only the blob
hash, and leaves the original proof valid:

```bash
olympus build --data ./data --dataset-id acme-corpus --version 1 \
  --shard-from-subdir --parser-id docling@2.3.1 --parser-version v1 \
  --model-hash blake3:aaaa1111 --license Apache-2.0 \
  --source https://other.example.org --created-at 1700000000 \
  --out m1c.json --index i1c.json
#   manifest_root: c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   (unchanged)
#   manifest blob: m1c.json  (sha = blake3:9cf4e678ce0922f29c04890b6eae5da6065aebd025d0aed8db654e6fcb3b2383)

olympus verify --proof p_in.json --manifest m1c.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee
# VALID INCLUSION: … is committed in anchored root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee (…)
```

That pair is the concrete form of "blob-bound, not leaf-bound": the proof
verifies against either blob because both commit the same root, and only the
blob hash distinguishes the licence and source declarations. A reader holding
only the proof learns nothing about either field, which is why step 4 of the
auditor path sends them back to the anchored blob.

**The version link.** `data2/` drops `train/doc-2.txt` and adds
`train/doc-4.txt`:

```bash
mkdir -p data2/train data2/eval
cp data/train/doc-1.txt data2/train/
printf 'delta record\n' > data2/train/doc-4.txt
cp data/eval/doc-3.txt data2/eval/

olympus build --data ./data2 --dataset-id acme-corpus --version 2 \
  --shard-from-subdir --parser-id docling@2.3.1 --parser-version v1 \
  --model-hash blake3:aaaa1111 --license CC-BY-4.0 \
  --source https://example.org/src --created-at 1700086400 \
  --out m2.json --index i2.json
#   manifest_root: b04f3bf2c7ed8f0ac89fde4af5612cbff8f4e8b42056e701162581b89b6c8f31

olympus diff --parent-manifest m1.json --parent-index i1.json \
  --child-manifest m2.json --child-index i2.json \
  --out-child m2_linked.json --out-diff diff.json
# sealed incremental v2 on parent v1
#   added:     1
#   removed:   1
#   diff_root: 818599fe909a3293c04716421fb9cd339ff6e3ab3356be9aa2aac619208acf4c

olympus link --child m2_linked.json --parent-manifest m1.json \
  --diff diff.json
# STRUCTURAL LINK OK: dataset 'acme-corpus' v2 names parent v1 − 1 + 1 (parent_root c9dc…, child_root b04f…, diff_root 818599fe…); manifests are unauthenticated and diff completeness is unproven
# (exit 3)
```

The record-level half of the link is ordinary proofs — removal is inclusion in
the parent plus exclusion in the child, and addition the reverse:

```bash
olympus prove --manifest m1.json --index i1.json --shard train --record train/doc-2.txt --kind inclusion --out rem_in.json
olympus prove --manifest m2.json --index i2.json --shard train --record train/doc-2.txt --kind exclusion --out rem_ex.json
olympus verify --proof rem_in.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   # VALID INCLUSION
olympus verify --proof rem_ex.json --manifest m2.json --expected-root b04f3bf2c7ed8f0ac89fde4af5612cbff8f4e8b42056e701162581b89b6c8f31   # VALID EXCLUSION

olympus prove --manifest m1.json --index i1.json --shard train --record train/doc-4.txt --kind exclusion --out add_ex.json
olympus prove --manifest m2.json --index i2.json --shard train --record train/doc-4.txt --kind inclusion --out add_in.json
olympus verify --proof add_ex.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   # VALID EXCLUSION
olympus verify --proof add_in.json --manifest m2.json --expected-root b04f3bf2c7ed8f0ac89fde4af5612cbff8f4e8b42056e701162581b89b6c8f31   # VALID INCLUSION

# the other direction: a v2 proof against the v1 manifest
olympus verify --proof add_in.json --manifest m1.json --expected-root c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee   # INVALID INCLUSION: LabelMismatch (v2 bundle, v1 manifest) (exit 1)
```

`diff`/`link` check the structure only, and `link` says so: a consistent link
is `STRUCTURAL LINK OK` (exit 3), never `VALID`, because neither manifest is
authenticated by the command and completeness is unproven — an empty diff over
a changed root, or an unlisted swap, reconciles the counts. Nothing at the
node enforces `parent` or `diff_root`, which is why the pinned record-level
proofs above are the actual claim. The same anchor rule applies to `verify`:
the manifest file is unauthenticated, so `VALID` (exit 0) requires
`--expected-root` pinned out of band; unpinned is `UNANCHORED` (exit 3).

**RFC-0000 exact layer.** The draft has no CLI, so its checks are the crate's
tests:

```bash
cargo test -p olympus-manifest --test content_compact_vectors   # 2 passed
cargo test -p olympus-manifest --test content_dataset           # 18 passed
```

The first replays `verifiers/test_vectors/dataset_compact_proof_vectors.json`:
8 positive vectors (M1-open and N1, depths 0 and 256, both N1 terminals) and 19
negative ones that each reject for a stated rule. There is no MD1 vector and no
header-substitution case in that file, which is the published-vector limit above
in its concrete form. The second exercises M1-open, N1, MD1, the blinded metadata
set and the builder's rejections, and confirms that a rewritten version,
dataset id or blinder changes `global_root`.

The ADR-0027 values above are pinned by
`clients/cli/tests/e2e.rs::docs_dataset_provenance_fixture_matches_the_pinned_values`,
which rebuilds this exact fixture and asserts the v1 root and blob hash, the
relabelled-model root, the relicensed blob hash and the v2 root and `diff_root`.
A change that moves any of them fails the CLI test suite instead of leaving this
page quoting stale output.

## Running a node without the desktop app

The embedded Axum server and Postgres can boot without the Tauri window using
the headless `olympus-server` binary (`src-tauri/src/bin/olympus-server.rs`).
[`headless-node.md`](../guides/headless-node.md) walks through building and starting it
on Linux and anchoring a manifest with `olympus commit` / `olympus fetch`. It is
a preview: the binary refuses `OLYMPUS_ENV=production` and is not a packaged
production daemon. For an external database see
[`external-postgresql-roles.md`](external-postgresql-roles.md).

## Terms

- **ledger shard** — the Olympus ledger shard registered in `shards` (ADR-0005).
  ADR-0027 uses this same identifier for its record grouping (`shard_id` in the
  manifest and leaf), so there is one shard identifier space, not two.
- **partition** — one of `2^p` content-key subtrees in RFC-0000. RFC-0000 calls
  this a “shard” in its user-facing text; it is not a ledger shard.
- **record** — an ADR-0027 unit, addressed by a committer-chosen `record_id`.
- **item** — an RFC-0000 unit, addressed by a content-derived key.
- **`manifest_root`** — the ADR-0027 global SMT root.
- **`item_root`** — the RFC-0000 item-tree root.
- **`global_root`** — the RFC-0000 root binding `item_root`, the profile tables,
  the dataset identity and the version.

## Related documents

- [ADR-0027 — dataset-manifest commitments](../adr/ADR-0027-dataset-manifest-commitments.md)
- [ADR-0003](../adr/ADR-0003-parser-version-leaf-domain-separator.md),
  [ADR-0004](../adr/ADR-0004-model-hash-leaf-domain-separator.md),
  [ADR-0005](../adr/ADR-0005-structured-leaf-prefix-shard-binding.md)
- [RFC-0000 — content-addressed dataset commitments](../rfcs/0000-content-addressed-dataset-commitments.md)
- [Dataset similarity companion](../rfcs/dataset-similarity.md) and
  [proof research](../rfcs/dataset-proof-research.md)
- [EU AI Act training-data crosswalk](../compliance/eu-ai-act-mapping.md)
- [`olympus` CLI](../../clients/cli/README.md) and
  [Python SDK](../../clients/python/README.md)
- [Manifest throughput benchmark](../benchmarks/manifest-throughput.md)
- [Dataset quickstart](../guides/dataset-quickstart.md) and
  [threat model](../threat-model.md)
- [Offline verifiers (Rust and JavaScript)](../../verifiers/)
- [External audit and legal-memo scope](../audits/manifest-external-audit-scope.md)
