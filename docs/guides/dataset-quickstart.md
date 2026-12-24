# Dataset quickstart

Commit a directory of files as a dataset manifest, then prove that a record is
in it, prove that another is not, and verify both. Everything below ran as
written against the `olympus` CLI (`clients/cli`) on a small public dataset;
the outputs shown are the real ones. For what these proofs do and do not mean,
read [`dataset-provenance.md`](../reference/dataset-provenance.md) first.

This flow is local: it needs no node and no network once you have the files.
To anchor the manifest on a node (`olympus commit`) and pull a ledger proof
(`olympus fetch`), see [`headless-node.md`](headless-node.md).

## 1. Build the CLI

```bash
cargo build --release --manifest-path clients/cli/Cargo.toml
```

`clients/cli` is its own Cargo workspace, so `--manifest-path` is required. To
run a command without locating the binary, use
`cargo run -q --release --manifest-path clients/cli/Cargo.toml -- <command>`;
the examples below write that as `olympus`.

## 2. Get a small dataset

Any directory of files works. This example uses four public CSVs from
[`mwaskom/seaborn-data`](https://github.com/mwaskom/seaborn-data), split into two
subdirectories (check the upstream license before reusing the files):

```bash
mkdir -p demo/train demo/eval
for f in iris tips penguins; do
  curl -fsS -o demo/train/$f.csv https://raw.githubusercontent.com/mwaskom/seaborn-data/master/$f.csv
done
curl -fsS -o demo/eval/titanic.csv https://raw.githubusercontent.com/mwaskom/seaborn-data/master/titanic.csv
```

## 3. Build the manifest

```bash
olympus build --data demo --shard-from-subdir \
  --dataset-id demo-seaborn --version 1 \
  --name "seaborn-data sample" --license "see upstream" \
  --source "github.com/mwaskom/seaborn-data" \
  --parser-id raw-bytes --parser-version v1 --model-hash none \
  --out manifest.json --index index.json
```

```text
built dataset 'demo-seaborn' v1
  records:       4
  shards:        2
  bytes hashed:  84083
  manifest_root: f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5
```

(`--created-at <unix>` pins the timestamp if you need a reproducible
`manifest.json`.)

- `--shard-from-subdir` makes each top-level subdirectory a shard (`train`,
  `eval`). Without it, all records go in one shard named `files`.
- **The record id keeps the subdirectory**: the file `demo/train/iris.csv` is
  record `train/iris.csv` in shard `train`, and the CLI prints that id once.
  Use `--record train/iris.csv`, not `--record iris.csv`.
- `manifest.json` is the small document you would anchor. `index.json` is the
  full record list, kept by the prover; the manifest never contains it.

## 4. Prove a record is in the dataset

```bash
olympus prove --manifest manifest.json --index index.json \
  --shard train --record train/iris.csv --out proof_in.json
olympus verify --proof proof_in.json --manifest manifest.json \
  --expected-root f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5
```

```text
VALID INCLUSION: train/iris.csv is committed in anchored root f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5 (manifest file claims dataset 'demo-seaborn' v1, not authenticated)
```

`--expected-root` is the `manifest_root` from step 3, pinned out of band (in a
real audit, from the anchored manifest copy — see "What `verify` trusts"
below). The manifest file alone is unauthenticated: without the pin the same
proof is `UNANCHORED INCLUSION …` with exit status 3, and a pin that differs
from the manifest root is `INVALID INCLUSION: RootMismatch` (exit 1).

## 5. Prove a record is not in the dataset

```bash
olympus prove --manifest manifest.json --index index.json \
  --shard train --record train/titanic.csv --out proof_out.json
olympus verify --proof proof_out.json --manifest manifest.json \
  --expected-root f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5
```

```text
VALID EXCLUSION: train/titanic.csv is absent from anchored root f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5 (manifest file claims dataset 'demo-seaborn' v1, not authenticated)
```

This proves the record id `train/titanic.csv` is absent from shard `train`. The
file `titanic.csv` does exist in the dataset, as `eval/titanic.csv` in shard
`eval`. An exclusion proof is about the identifier you ask for, not about the
file's content.

## 6. What a failed check looks like

Verifying the same inclusion proof against a manifest built from different data
is rejected:

```text
INVALID INCLUSION: RootMismatch
error: proof did not verify: RootMismatch
```

(exit status 1).

## 7. A new version: `diff` and `link`

Make version 2 by removing `train/tips.csv` and adding `train/planets.csv`
(another file from the same public repository), then build it with
`--version 2` and the same provenance flags:

```bash
cp -r demo demo-v2 && rm demo-v2/train/tips.csv
curl -fsS -o demo-v2/train/planets.csv https://raw.githubusercontent.com/mwaskom/seaborn-data/master/planets.csv
olympus build --data demo-v2 --shard-from-subdir \
  --dataset-id demo-seaborn --version 2 \
  --name "seaborn-data sample" --license "see upstream" \
  --source "github.com/mwaskom/seaborn-data" \
  --parser-id raw-bytes --parser-version v1 --model-hash none \
  --out manifest_v2.json --index index_v2.json
```

`diff` compares the two versions and writes a diff file plus a copy of the child
manifest that records its parent and a summary of the diff. Pass `--out-child`;
without it, `diff` overwrites `--child-manifest`:

```bash
olympus diff \
  --parent-manifest manifest.json --parent-index index.json \
  --child-manifest manifest_v2.json --child-index index_v2.json \
  --out-child manifest_v2_linked.json --out-diff diff.json
```

```text
sealed incremental v2 on parent v1
  added:     1
  removed:   1
  diff_root: …
```

`link` checks that the child names the parent you expect, that the diff
artifact's endpoints (dataset, versions, roots, record counts) match both
manifests, and that its diff summary matches the diff file:

```bash
olympus link --child manifest_v2_linked.json --diff diff.json \
  --parent-manifest manifest.json
```

```text
STRUCTURAL LINK OK: dataset 'demo-seaborn' v2 names parent v1 − 1 + 1 (parent_root …, child_root …, diff_root …); manifests are unauthenticated and diff completeness is unproven
```

(exit status 3 — `link` is structural only and never prints `VALID`.)

Each of these was rejected, with exit status 1:

| Change | Result |
|---|---|
| a different parent manifest than the child names | `ParentMismatch` |
| diff endpoints relabelled (version/root/count/dataset) | `EndpointMismatch` |
| a record's `content_hash` edited in `diff.json` | `DiffMismatch` |
| the child from step 7's `build`, before `diff` filled in its parent | `NoParent` |

### What `link` does not prove

`link` is a **structural** check. It does not check that the records in the diff
file were really removed or added, and it does not need the record index. Someone
could write a false diff together with a matching summary and `link` would accept
it. To check the claim itself, prove each changed record against both versions:

```bash
# removed record: in v1, absent from v2
olympus prove --manifest manifest.json --index index.json \
  --shard train --record train/tips.csv --out r1.json
olympus verify --proof r1.json --manifest manifest.json --expected-root f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5              # VALID INCLUSION
olympus prove --manifest manifest_v2_linked.json --index index_v2.json \
  --shard train --record train/tips.csv --out r2.json
olympus verify --proof r2.json --manifest manifest_v2_linked.json --expected-root <v2 manifest_root>    # VALID EXCLUSION
```

Added records are the mirror image (`train/planets.csv`: exclusion against v1,
inclusion against v2); all four checks passed. The library functions
`verify_removed` and `verify_added` in `crates/olympus-manifest/src/diff.rs` do
this pairing in code and also require both proofs to name the same record. The
CLI does not expose them, so with the CLI you pair the proofs yourself.

## What `verify` trusts

`olympus verify` checks the proof against the manifest file you give it, but
that file is unauthenticated: `VALID` (exit 0) additionally requires
`--expected-root <64hex>` to match its `manifest_root` exactly, and the
verdict names the full anchored root. The pin does not cover the dataset name
or version, so the verdict prints those as what the file claims. Without a pin
the result is `UNANCHORED` (exit 3); a mismatched pin is `INVALID …: RootMismatch`
(exit 1). In a real audit, pin the root from the anchored manifest copy (its
hash is committed to the ledger), not from the party being audited — a
self-consistent proof+manifest pair from that party is exactly the
`UNANCHORED` case.

## Notes

- Proof files are about 30 KB as compact JSON but the CLI writes them
  pretty-printed, about 108 KB each here. Size is fixed by the 256 SMT siblings
  and does not grow with the dataset (see the
  [throughput measurements](../benchmarks/manifest-throughput.md)).
- `olympus commit` and `olympus fetch` need `--features server` and a running
  node; they were run against a local headless node and are documented in
  [`headless-node.md`](headless-node.md), not in this local flow. The raw
  `fetch` output is not accepted by `olympus verify`.
