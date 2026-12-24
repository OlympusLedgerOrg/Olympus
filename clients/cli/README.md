# olympus — dataset-manifest client (CLI/SDK)

A `cargo install`-able client for Olympus **dataset manifests** (ADR-0027). It
hashes shards locally, builds a manifest whose `manifest_root` commits millions
of records, commits that root to an Olympus node, and produces / verifies
record-level **inclusion** and **exclusion** proofs — headless, no desktop app,
no GUI. Drop it into a data pipeline.

It is a standalone Cargo workspace, **not** part of the main Olympus workspace.
It ships from the matching Olympus source revision, including its internal
protocol crates.

**Scope.** This client implements the **ADR-0027** record-ID-keyed manifest
layer. The content-addressed commitments in
[RFC-0000](../../docs/rfcs/0000-content-addressed-dataset-commitments.md) live in
the `olympus_manifest::content` library (exact P1 core) and the
`dataset-build` / `dataset-verify` commands described below.

## Install / build

The supported distribution is the **full Olympus source checkout**, not a
crates.io package. Both `olympus-crypto` and `olympus-manifest` are intentionally
unpublished, so installing the CLI by registry name, packaging just
`clients/cli` with `cargo package`, or downloading that directory alone cannot
resolve its protocol dependencies.

Clone the Olympus repository, select the exact trusted commit or release tag
you intend to use, and run the following from the repository root. Use Rust
1.95.0 (the version pinned in the repository's `rust-toolchain.toml`) and a
native C toolchain. No desktop dependencies or running node are needed for
the installation.

```bash
git clone https://github.com/OlympusLedgerOrg/Olympus.git
cd Olympus
# Select your trusted full commit SHA (or an approved release tag).
git checkout --detach <revision>
git rev-parse HEAD

# Choose one install variant; the lockfile pins all registry dependencies.
cargo install --locked --path clients/cli                    # offline core
cargo install --locked --path clients/cli --features server  # adds commit/fetch
```

Cargo puts `olympus` (`olympus.exe` on Windows) in the Cargo home `bin`
directory, normally `~/.cargo/bin` (Windows: `%USERPROFILE%\.cargo\bin`).
Override the prefix with Cargo's `--root <directory>` if desired. Ensure its
`bin` directory is on PATH; check the exact installed executable with
`olympus help`. An existing installation can be replaced deliberately by
re-running the chosen install with `--force`.

A build without installation is also supported:

```bash
cargo build --locked --release --manifest-path clients/cli/Cargo.toml
cargo build --locked --release --features server --manifest-path clients/cli/Cargo.toml
```

The offline core needs no network **at runtime**; fetching locked build
dependencies may require a connection. The `server` feature pulls a blocking
`reqwest` (rustls, no OpenSSL) for talking to a node. CI installs the
server-enabled CLI into a fresh prefix, then runs it outside the
checkout with synthetic data (including verification and rejection tests).
The separate live-client rehearsal stages the release binary and tests HTTP
against a disposable node.
A public signed, standalone binary distribution is not provided by these
source-install checks.

### Unsigned Linux rehearsal downloads

If a successful run of the **Isolated live client rehearsal** workflow is
available for your exact trusted revision, its Actions run artifacts retain
the tested Linux CLI binary and Python SDK wheel for 14 days. Choose the
`olympus-client-rehearsal-linux-<arch>-<sha>` artifact of that run, extract it,
and verify `SOURCE_REVISION` equals the selected full commit SHA. From the
extracted directory on Linux:

```bash
cat SOURCE_REVISION
sha256sum -c SHA256SUMS
chmod +x olympus  # Actions ZIP extraction can lose executable permissions
./olympus help
```

Stop if the revision or any hash differs. The checksums bind the files to the
downloaded manifest; they are **not signatures** or independent release
attestations. The artifact also carries the CLI lockfile, LICENSE, NOTICE and
the source's third-party license inventory. It is for controlled pre-v1
rehearsals only, not a signed production release or a complete
artifact-level redistribution compliance assessment. No registry publication
or additional dependency installation is implied. If no matching artifact is
available, use the locked source installation above.

## The pipeline loop

```bash
# 1. Build a manifest + record index from a local dataset directory.
#    --shard-from-subdir uses each top-level subdir as a shard id.
olympus build --data ./dataset --dataset-id acme-corpus --version 1 \
    --shard-from-subdir --model-hash <hash-of-parser-model> \
    --out manifest.json --index index.json

# 2. Commit to an Olympus node. This uploads the full canonical manifest
#    document as the multipart "file" (see `commit` in clients/cli/src/server.rs);
#    the node hashes and stores that blob, which anchors the manifest_root it
#    contains to the ledger and returns a proof_id + content_hash.
olympus commit --manifest manifest.json --server https://node.example --api-key $OLY_KEY

# 3. Prove a record IS in the dataset (inclusion) — or is NOT (exclusion).
#    A record id is the POSIX path relative to --data, so with --shard-from-subdir
#    the shard name is part of it.
olympus prove --manifest manifest.json --index index.json \
    --shard train --record train/doc-00042.txt --out proof.json   # kind auto-detected

# 4. Verify a proof offline, pinned to the manifest_root from the anchored
#    manifest copy (obtained out of band, not from the prover).
olympus verify --proof proof.json --manifest manifest.json \
    --expected-root <64-hex manifest_root>
#  -> VALID INCLUSION: train/doc-00042.txt is committed in anchored root <full root> (manifest file claims dataset 'acme-corpus' v1, not authenticated)
```

> `record_id` is the POSIX path relative to `--data` (`train/doc-00042.txt`), not
> a bare file name; ids are listed in `index.json`. `olympus verify` prints the
> id once, as `<shard>/<record_id>`. `--kind auto` refuses an id that is not in
> the index when its basename matches a committed record or the id exists under
> another shard, and refuses a shard the index does not have — it names the real
> id instead of returning a valid exclusion proof for a question nobody asked.
> Pass `--kind inclusion` when the record must be present, or `--kind exclusion`
> to assert absence anyway.

> **Verdicts name their anchor.** The manifest file given to `verify` is
> unauthenticated, so `VALID` (exit 0) requires `--expected-root <64hex>`
> pinned out of band and names the full root. The dataset name and version come
> from the manifest file, which the pin does not cover, so they are printed as
> what that file claims. Without a pin, a structurally consistent proof is `UNANCHORED` (exit 3); a pin that
> differs from the manifest root is `INVALID …: RootMismatch` (exit 1), as is
> any structural failure. A malformed pin and unknown flags fail closed.

> `--model-hash` identifies the **parser's model artifact** that produced the
> records (for example the OCR/layout weights), not the model trained on the
> dataset. `--license` and `--source` are dataset-level metadata inside the
> manifest blob; they are authenticated by the blob's ledger anchor but are not
> folded into `manifest_root` or covered by a record proof. See
> [`docs/reference/dataset-provenance.md`](../../docs/reference/dataset-provenance.md).

## Content-addressed datasets (RFC-0000, signed header)

`dataset-build` / `dataset-verify` commit a dataset keyed by *content*, so a
rights holder can later ask whether their exact work is in it. They sit beside
the ADR-0027 `build` / `verify` above and are independent of them. The RFC is
still a **draft**, so the byte layouts may change before it is accepted.

```bash
# A JSONL file (one JSON object per line; --field points at the content string)
olympus dataset-build --data train.jsonl --field /text --out ./v1 \
    --dataset-id acme-corpus --version 1 --key-file ./signing.key
# …or a directory (every file is one item, committed byte-for-byte)
olympus dataset-build --data ./docs --out ./v1 --dataset-id acme-docs \
    --version 1 --key-file ./signing.key

# Anyone holding the header, the signature and the publisher's public key:
olympus dataset-verify --header v1/header.bin --signature v1/header.sig.json \
    --public-key <64-hex-chars>
```

`--key-file` holds an Ed25519 seed (hex). It is created with mode `0600` on first
use and refused if other users can read it, because an ephemeral key would leave
every signed header unverifiable. Back it up. Outputs are never overwritten.

`sidecar.json` is **private witness material** (the preimages behind every
commitment). Keep it with the publisher; pass it to `dataset-verify --sidecar`
to check it is bound to the signed header.

Not yet here: item metadata (source URI / license / blinders), M1/N1 proofs
(`dataset-prove`), and the hybrid ML-DSA-65 signature suite, which is not
implemented in `olympus-crypto` yet. Key generation needs `/dev/urandom`, so on
non-Unix platforms create the key file yourself.

## Incremental versions (`v2 = v1 − removed + added`)

```bash
# Build v2 the same way (against the new dataset state), then seal the diff:
olympus diff \
    --parent-manifest m1.json --parent-index i1.json \
    --child-manifest  m2.json --child-index  i2.json \
    --out-child m2_linked.json --out-diff diff.json
#  -> sealed incremental v2 on parent v1   added: N   removed: M   diff_root: ...

# Structural version-link check from the artifacts alone:
olympus link --child m2_linked.json --parent-manifest m1.json \
    --diff diff.json
#  -> STRUCTURAL LINK OK: ... (exit 3)
```

`link` never prints `VALID`: neither manifest is authenticated and diff
completeness (no unlisted changes between the roots — an empty diff over a
changed root reconciles) is unproven, so a consistent link is
`STRUCTURAL LINK OK` with exit 3 and an inconsistent one is `INVALID LINK`
with exit 1.

The record-level guarantee behind a link is established with ordinary proofs:
each *removed* record has an inclusion proof in the parent + an exclusion proof
in the child; each *added* record, the reverse.

## Commands

| Command | Network? | Purpose |
|---|---|---|
| `build` | no | Hash a directory into a manifest + record index |
| `prove` | no | Inclusion/exclusion proof for a record (`--kind inclusion\|exclusion\|auto`) |
| `verify` | no | Verify a proof against a pinned `--expected-root` (unpinned: `UNANCHORED`, exit 3) |
| `diff` | no | Seal an incremental version + emit the diff artifact |
| `link` | no | Structural version-link check (`STRUCTURAL LINK OK`, exit 3; never `VALID`) |
| `hash` | no | BLAKE3-hash a file |
| `commit` | yes (`--features server`) | POST a manifest to a node (`/ingest/files`) |
| `fetch` | yes (`--features server`) | Pull a committed blob's ledger evidence by content hash |

Run any command with no arguments to see its flags.

## Library use (SDK)

The commitment logic lives in the `olympus-manifest` crate; the CLI is a thin
wrapper. Depend on it directly to build/verify manifests in your own Rust:

```rust
use olympus_manifest::{commit::seal, DatasetMetadata, RecordIndex};
let sealed = seal("acme-corpus", 1, now, DatasetMetadata::default(), &index)?;
let proof  = sealed.prove_inclusion("train", "doc-00042.txt", 1)?;
let ok     = olympus_manifest::proof::verify(&proof, &sealed.manifest_root())?.is_valid();
```

See ADR-0027 (`docs/adr/ADR-0027-dataset-manifest-commitments.md`) for the design
and `docs/benchmarks/manifest-throughput.md` for performance.

## Offline ledger-evidence verification

Verify a record's ledger evidence (`olympus fetch` output, the body of
`GET /ingest/records/hash/{hash}/inclusion`) without contacting an Olympus
node:

```text
olympus verify ledger.json --pq-public-key <hex>
```

`--pq-public-key` is required: it pins the ledger operator's SLH-DSA-SHA2-256s
checkpoint public key (64 bytes, lowercase hex, obtained out of band). The
evidence names its signer only by key ID, and that ID must be the pinned key's.
The command recomputes the record's `OLY:SNAP:LEAF:V1` leaf from `contentHash`
and `originalRoot`, folds the path to the checkpoint's snapshot root, and
verifies the checkpoint's signature (ADR-0048 step 4); it never reads the
evidence's own `serverReportsValid`. It returns a non-zero exit code naming
the first failed check for malformed or invalid evidence, a missing or
different key, and unknown flags. The retired `olympus-proof-v1` bundle (a
Baby Jubjub signature over the Poseidon snapshot tree) and the old
`--authority-key` flag are refused by name.

**Bind fetched evidence to its manifest blob.** Step 1 of the auditor path needs
both halves: the evidence says the blob's BLAKE3 is anchored, and the blob
supplies the `manifest_root`. One offline command checks the join:

```bash
olympus fetch --hash <content_hash> --server https://node.example --out ledger.json
olympus verify ledger.json --manifest manifest.json --pq-public-key <hex>
#  -> Manifest: BOUND to content_hash <content_hash> (manifest_root <hex>)
```

The manifest bytes must hash to the evidence's `contentHash` (an input to the
signed leaf) and must parse as an Olympus dataset manifest; a tampered or
wrong blob is refused before any root is reported.
