<!--
SPDX-FileCopyrightText: 2026 Olympus Contributors
SPDX-License-Identifier: Apache-2.0
-->

# Sample checkpoint history

A small published history for testing readers of the format in
[`docs/reference/checkpoint-history.md`](../../../docs/reference/checkpoint-history.md).

> **Made up, not evidence.** The signing key is a public test key, and the Bitcoin
> block does not exist. Its header was mined for this sample at the easiest target
> mainnet allows. It passes every check a reader can make on a header, which is why
> a headers file must come from a source you trust.

| File                        | What it is                                                           |
| --------------------------- | -------------------------------------------------------------------- |
| `checkpoints/`              | Three entries of shard `files`, at sizes 1, 2 and 5                  |
| `checkpoint-public-key.hex` | The signer's key                                                     |
| `bitcoin-headers.json`      | The block that entries 1 and 2 are stamped in. Entry 3's is left out |

Entry 3 skips records, so it has a consistency proof.

From `verifiers/rust`:

```bash
S=../samples/checkpoint-history
cargo run --release --locked --bin olympus-verifier -- verify-checkpoint-history \
  --history $S --pq-public-key "$(cat $S/checkpoint-public-key.hex)" \
  --btc-headers $S/bitcoin-headers.json
```

| Look up with `--checkpoint`                | Expect                      | Exit |
| ------------------------------------------ | --------------------------- | ---- |
| entry 2's position                         | published and time verified | 0    |
| entry 3's position                         | published, time unchecked   | 3    |
| `files:3:` and any root                    | not published               | 3    |
| `files:2:` and a root other than entry 2's | conflict                    | 1    |

`cargo run --release --locked --example gen_checkpoint_history_sample` writes these
files again. `verifiers/rust/tests/checkpoint_history.rs` reads them.
