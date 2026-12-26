# Published checkpoint history: format and offline checks

> **Status:** format v1, in use. The public archive
> [`OlympusLedgerOrg/olympus-checkpoints`](https://github.com/OlympusLedgerOrg/olympus-checkpoints)
> has held entries in it since 2026-12-19.

A checkpoint signature shows that a node signed a root. It does not show that the
node showed everyone the same root, or when. Two more inputs answer those, and
anyone checking Olympus evidence offline can bring them:

- a local copy of the **published history**, to check that a checkpoint is on the
  one line the signer published;
- **Bitcoin block headers** from a source the reader trusts, to check when a
  published checkpoint existed at the latest.

This page is for people writing such a reader, in any language.
`olympus-verifier verify-checkpoint-history` is the reference, and
[`verifiers/samples/checkpoint-history/`](../../verifiers/samples/checkpoint-history/)
is test data for others.

## The history

A plain directory, normally a clone of the archive. Readers use the files as they
are and need neither Git nor its commits.

```text
checkpoints/00000000000000000001.json              the signed checkpoint
checkpoints/00000000000000000001.ots               its OpenTimestamps receipt
checkpoints/00000000000000000003.consistency.json  only where records were skipped
```

Names are a 20-digit entry number, from 1 without a gap. `checkpoints/` holds
nothing else. The number counts publications. It is not a checkpoint's size, and
one archive can interleave several shards.

| File                | Limit   | Content                                                                        |
| ------------------- | ------- | ------------------------------------------------------------------------------ |
| `.json`             | 512 KiB | One item of `GET /monitor/checkpoints`, byte for byte as the node served it    |
| `.ots`              | 1 MiB   | A detached OpenTimestamps receipt that stamps the checkpoint's anchor hash     |
| `.consistency.json` | 8 KiB   | `{"prior_size": 2, "nodes": ["<64 hex>", …], "digest": "<64 hex>"}` (ADR-0049) |

### The checkpoint file

The fields a reader needs. Numbers that are signed are decimal strings, and hex is
lowercase. Ignore other fields, such as `checkpointId`, `anchoring` and `witness`:
nothing signs them.

| Field           | Meaning                                                                    |
| --------------- | -------------------------------------------------------------------------- |
| `formatVersion` | `"3"`                                                                      |
| `shardId`       | 1 to 128 of `A-Z a-z 0-9 : . _ -`                                          |
| `size`          | Records under the root                                                     |
| `snapshotRoot`  | The root                                                                   |
| `priorRoot`     | The root one record earlier                                                |
| `signedAtUnix`  | When, by the signer's own clock                                            |
| `blake3SmtRoot` | The shard's parser-SMT root                                                |
| `pqSuite`       | `"slh-dsa-sha2-256s"`                                                      |
| `keyIdHex`      | Which key signed. The key itself is never in the archive                   |
| `signatureHex`  | 29,792 bytes                                                               |
| `appendLeaf`    | The newest record's leaf                                                   |
| `appendPath`    | `path_elements` and `path_indices` for that leaf, 32 of each, leaf to root |
| `anchorHash`    | What the receipt stamps. Recompute it                                      |

[`checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md#digests) defines the
signed message, the key ID and the anchor hash. A bundle nests the same values
under other names.

### Checking it

Take the signer's public key from the operator, never from the archive. For
`OlympusLedgerOrg/olympus-checkpoints` it is:

```text
public key  8f2bb904d15708600f95ac2e6f6c59b3cf9b5d0359ddb74344d3fafc6def042d129006dea5592b6d282a8acb4564420d78570de19d6d122c0ef8324d1666e5d7
key ID      85b1f984876c8f56cc3588540e706b67b91c92890d448e41e3374fdd2fe143d3
```

The same GitHub organization controls this page and that archive. If you need more
than that, confirm the key with the operator another way, and keep your own copy.

Read the entries in order, and refuse the history at the first one that fails:

1. The signature verifies under that key, and the append path leads from
   `priorRoot` to `snapshotRoot`.
2. If the shard has an earlier entry, this one is larger. When it is larger by
   one, its `priorRoot` is the earlier root and there is no consistency file.
   Otherwise the consistency file proves that this root extends the earlier one.
3. The recomputed anchor hash equals `anchorHash`, and the receipt stamps it and
   holds at least one Bitcoin attestation.

A reader that knows where a shard should start checks its first entry against that
position by rule 2. Otherwise the history says nothing about records before the
first entry, unless that entry has size 1: then step 1 already shows that nothing
came before it.

One key signs the whole history. How an archive carries on after a key change is
not defined yet.

### Looking a checkpoint up

Compare shard, size and root, under the same signer key:

| The history has                       | Result                                                               |
| ------------------------------------- | -------------------------------------------------------------------- |
| the same shard, size and root         | **Published**                                                        |
| the same shard and size, another root | **Conflict**: the signer signed two histories. Keep both as evidence |
| no entry at that size                 | **Not published**: neither shown nor contradicted                    |

Not every checkpoint is published, so "not published" is not a failure. To get a
"published" answer, use evidence under a checkpoint that is in the archive.

### What it does not show

- **That everyone sees the same archive.** Its owner can replace it. Keep the last
  position you saw, and look it up in each newer copy: anything but "published"
  means the history changed.
- **That every record or checkpoint was published.**

## The time

An OpenTimestamps receipt is a chain of hash steps from the anchor hash to the
Merkle root of a Bitcoin block. It proves nothing until that root is compared with
the block's real header, and a reader working offline has to be given the header.

### The headers file

The same file a node reads through `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS`, at most
16 MiB and 50,000 headers, with heights increasing:

```json
{
  "schema_version": 1,
  "network": "bitcoin-mainnet",
  "headers": [
    {
      "height": 980866,
      "header_hex": "<160 hex: the 80-byte header>",
      "block_hash_hex": "<64 hex: its hash, as block explorers print it>"
    }
  ]
}
```

It needs only the blocks the receipts name. Each header must hash to its
`block_hash_hex` and meet the proof-of-work target it states.

**These checks do not make a headers file trustworthy.** They catch damage. A
header states its own target, and the easiest one allowed costs a laptop minutes
to meet: the header in the sample was made that way. What makes a file worth
trusting is where it comes from. The strongest source is the reader's own Bitcoin
node. A headers file that arrives with the evidence is worth nothing.

[`scripts/export_bitcoin_headers.py`](../../scripts/export_bitcoin_headers.py) writes
this file from a Bitcoin Core node.

### Optional hosted-provider agreement

For operators without a locally validating node, the separate
`scripts/export_bitcoin_provider_headers.py` command compares Chainstack Bitcoin
mainnet RPC with Blockstream's public mainnet API. It requires both providers
to agree on every requested block height, block hash, raw header and the
best-chain status, with at least six confirmations from each. It checks
header hashes, mainnet target bounds and proof of work, then rechecks both
tips and the terminal height. A mismatch, unavailable provider or malformed
response aborts without a single-source fallback.

Request an explicit range of at most 100 blocks:

```sh
python scripts/export_bitcoin_provider_headers.py --first 981620 --last 981620 --out hosted-headers.json
```

Use a key-protected Chainstack HTTPS RPC endpoint. The command prompts
without echo in an interactive terminal if
`OLYMPUS_CHAINSTACK_BITCOIN_RPC_URL` is not set; automated operators may
inject that variable from their local secret store into the process
environment. Never put the credential in command arguments, Git, or
chat. No credential is sent to Blockstream; only public block heights
and block hashes are requested. Redirects are refused.

The existing v1 file remains unchanged, with a separate
`hosted-headers.json.provenance.json` describing the observation and the
SHA-256 of the exact header manifest bytes. Preserve both. Provider
agreement is **not independent fully validating Bitcoin Core evidence**;
the sidecar is an operator observation, not signed provider testimony.
To opt in on a node, explicitly select
`OLYMPUS_ANCHOR_OTS_BITCOIN_HEADER_SOURCE=chainstack-and-blockstream`
and set `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS` to the exported manifest.
Keep the adjacent sidecar with the exact filename ending in
`.provenance.json`. Both are required and the node checks the sidecar's
manifest SHA-256, source, per-height confirmation coverage and observation
time; observations expire after 24 hours for new verifications. Regenerate
both files to refresh (a transient mismatch fails closed). If the input was invalid
at startup, configure valid inputs and restart before verification resumes. The node checks
the OTS receipt against the operator-pinned PoW-validated header as before.
A successful append-only verification records the sidecar SHA-256 and
observation time in its receipt metadata. GODMODE labels this as an
operator-pinned header with reported Chainstack + Blockstream agreement,
not independent full-node validation. Historical rows remain generic; no
old receipt is relabelled. Without explicit source mode a present sidecar
is rejected rather than ignored. The standalone verifier still accepts
v1 headers and requires its own trust in their source; it does not consume
the sidecar. A sidecar's hash binding is not provider authentication.

### Checking a receipt

Follow every branch of the receipt, and compare each Bitcoin attestation with the
header at its height:

| The headers have                        | Result                                                         |
| --------------------------------------- | -------------------------------------------------------------- |
| a block whose Merkle root matches       | **Verified**: the checkpoint existed when that block was mined |
| none of the heights the receipt names   | **Unchecked**                                                  |
| such a height, and no root that matches | **Failed**                                                     |

One match is enough. The block's time is set by its miner and can be off by about
two hours. The result is an upper bound: it says nothing about how much earlier the
checkpoint existed.

Readers need limits here, because a small receipt can expand without bound. The
reference allows 256 steps on one path, 4,096 bytes in one message and 4 MiB of
messages in all. Real paths have taken 72 to 84 steps so far, so a limit of 64
refuses them.

## Running it

```bash
git clone https://github.com/OlympusLedgerOrg/olympus-checkpoints
cd verifiers/rust
cargo run --release --locked --bin olympus-verifier -- verify-checkpoint-history \
  --history <clone> --pq-public-key <128 hex, from the operator> \
  [--start <shard>:<size>:<root>]... \
  [--checkpoint <shard>:<size>:<root>] \
  [--btc-headers <headers.json>]
```

| Exit | Meaning                                                                                        |
| ---- | ---------------------------------------------------------------------------------------------- |
| 0    | The history holds. The checkpoint, if given, is in it, and with headers its time is verified   |
| 1    | The history does not hold, it conflicts with the checkpoint, or a receipt contradicts a header |
| 2    | Bad arguments or an unusable headers file                                                      |
| 3    | The history holds, but the checkpoint is not in it, or its time could not be checked           |

Without `--checkpoint`, exit 0 with headers does not mean that every entry's time
was verified. The report says so for each entry.
