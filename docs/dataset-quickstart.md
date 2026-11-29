# Dataset quickstart

Commit a directory of files as a dataset manifest, then prove that a record is
in it, prove that another is not, and verify both. Everything below ran as
written against the `olympus` CLI (`clients/cli`) on a small public dataset;
the outputs shown are the real ones. For what these proofs do and do not mean,
read [`dataset-provenance.md`](dataset-provenance.md) first.

This flow is local: it needs no node and no network once you have the files.
Anchoring the manifest to a node (`olympus commit`) is not covered here because
it was not run.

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
  record `train/iris.csv` in shard `train`. The CLI therefore prints it as
  `train/train/iris.csv` (shard, then record id). Use `--record train/iris.csv`,
  not `--record iris.csv`.
- `manifest.json` is the small document you would anchor. `index.json` is the
  full record list, kept by the prover; the manifest never contains it.

## 4. Prove a record is in the dataset

```bash
olympus prove --manifest manifest.json --index index.json \
  --shard train --record train/iris.csv --out proof_in.json
olympus verify --proof proof_in.json --manifest manifest.json
```

```text
VALID INCLUSION: train/train/iris.csv is committed in dataset 'demo-seaborn' v1 (root f81856ac978aee29…)
```

## 5. Prove a record is not in the dataset

```bash
olympus prove --manifest manifest.json --index index.json \
  --shard train --record train/titanic.csv --out proof_out.json
olympus verify --proof proof_out.json --manifest manifest.json
```

```text
VALID EXCLUSION: train/train/titanic.csv is absent from dataset 'demo-seaborn' v1 (root f81856ac978aee29…)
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

## What `verify` trusts

`olympus verify` checks the proof against the `manifest_root` in the manifest
file you give it. It does not decide whether that manifest is the genuine one.
In a real audit, take the manifest from the anchored copy (its hash is
committed to the ledger), not from the party being audited.

## Notes

- Proof files are about 30 KB as compact JSON but the CLI writes them
  pretty-printed, about 108 KB each here. Size is fixed by the 256 SMT siblings
  and does not grow with the dataset (see the
  [throughput measurements](benchmarks/manifest-throughput.md)).
- `olympus diff` and `olympus link` (incremental versions) and
  `olympus commit` / `olympus fetch` (need `--features server` and a node) were
  not exercised for this page.
