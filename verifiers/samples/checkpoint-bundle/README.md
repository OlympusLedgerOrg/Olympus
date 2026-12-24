<!--
SPDX-FileCopyrightText: 2026 Olympus Contributors
SPDX-License-Identifier: Apache-2.0
-->

# Sample checkpoint bundle: a walkthrough for reviewers

This folder lets you check an Olympus checkpoint bundle yourself, on your own
computer, without trusting Olympus or the person who sent it. It takes about
five minutes and needs only [Node.js](https://nodejs.org/) 22 or later.

> **These files are samples, not evidence.** The signing key here is a fixed
> test key that is published in this repository, so anyone can make bundles
> that verify under it. A real check uses a bundle from a real Olympus node and
> a key you got through a channel you trust (see
> [What you must get independently](#what-you-must-get-independently)).

## What a checkpoint bundle claims

An Olympus node keeps an append-only log of records. From time to time it
publishes a **checkpoint**: a short fingerprint (the _root_) of everything in
the log so far, signed with the node's key. A checkpoint bundle packages one
checkpoint with the proof material needed to check it.

Verifying a bundle answers three questions:

1. **Was it signed by the node's key?** The signature is SLH-DSA, a
   post-quantum signature scheme standardised by NIST as FIPS 205.
2. **Does it extend history you already trust?** You give the verifier an
   earlier checkpoint you already accept (the _anchor_). The bundle must prove
   that the new log is the old log plus new records, with nothing removed or
   rewritten.
3. **Is the bundle internally consistent?** Every digest it states is
   recomputed, not trusted.

A checkpoint bundle says nothing about any particular document. Whether a
specific document is in the log is a separate check (see
[`docs/reference/court-evidence.md`](../../../docs/reference/court-evidence.md) §3).

## The files

| File                        | What it is                                                                                     |
| --------------------------- | ---------------------------------------------------------------------------------------------- |
| `valid-bundle.json`         | A correct bundle: checkpoint of a log with 5 records, extending an earlier one with 4 records. |
| `tampered-signature.json`   | The same bundle with its signature altered.                                                    |
| `tampered-history.json`     | The same bundle with the proof linking it to the earlier checkpoint altered.                   |
| `checkpoint-public-key.hex` | The node's public key (the test key).                                                          |
| `anchor.pin`                | The earlier checkpoint you trust, written as `<number of records>:<root>`.                     |

## Run it

From the repository root:

```bash
cd verifiers/javascript
npm ci
KEY=$(cat ../samples/checkpoint-bundle/checkpoint-public-key.hex)
ANCHOR=$(cat ../samples/checkpoint-bundle/anchor.pin)
```

### 1. The correct bundle

```bash
node verify.js verify-checkpoint --bundle ../samples/checkpoint-bundle/valid-bundle.json \
  --pq-public-key "$KEY" --anchor "$ANCHOR"
```

The last line should start with `VALID (anchored: ...` and the command exits
with status `0`. Each `OK` line above it is one check that passed.

### 2. A forged signature

```bash
node verify.js verify-checkpoint --bundle ../samples/checkpoint-bundle/tampered-signature.json \
  --pq-public-key "$KEY" --anchor "$ANCHOR"
```

Expect `INVALID [2/5 checkpoint] signature:invalid_signature ...` and exit
status `1`. The signature does not match the key, so nothing else in the
bundle can be relied on.

### 3. Rewritten history

```bash
node verify.js verify-checkpoint --bundle ../samples/checkpoint-bundle/tampered-history.json \
  --pq-public-key "$KEY" --anchor "$ANCHOR"
```

Expect `INVALID [4/5 consistency] prior_root_mismatch ...` and exit status
`1`. The signature is valid, but the bundle cannot show that its log grew out
of the earlier checkpoint you trust.

### 4. No anchor given

```bash
node verify.js verify-checkpoint --bundle ../samples/checkpoint-bundle/valid-bundle.json \
  --pq-public-key "$KEY"
```

Expect `UNANCHORED (signature valid; no anchor pin supplied; ...)` and exit
status `3`. The signature checks out, but without an anchor of your own the
verifier will not call the bundle VALID. A node could otherwise show
different people different histories, each correctly signed.

## What the results mean

| Result            | Exit | Meaning                                                                                     |
| ----------------- | ---- | ------------------------------------------------------------------------------------------- |
| `VALID`           | 0    | Signed by the key you gave, and extends the anchor you gave.                                |
| `VALID_WITNESSED` | 0    | As `VALID`, and enough independent witnesses you named also signed it (`--witness-pin`).    |
| `INVALID`         | 1    | Something was altered or does not match. The line names the failed check.                   |
| `MALFORMED`       | 2    | The file is not a well-formed bundle, or an argument is wrong.                              |
| `UNANCHORED`      | 3    | Signed correctly, but not tied to history you trust, or in an older format that is refused. |

## Check it a second way

The same check is implemented separately in Rust. If you have
[Rust](https://rustup.rs/) installed, run from the repository root:

```bash
cd verifiers/rust
cargo build --release --locked --bin olympus-verifier
./target/release/olympus-verifier verify-checkpoint \
  --bundle ../samples/checkpoint-bundle/valid-bundle.json \
  --pq-public-key "$(cat ../samples/checkpoint-bundle/checkpoint-public-key.hex)" \
  --anchor "$(cat ../samples/checkpoint-bundle/anchor.pin)"
```

It should print the same verdict and exit with the same status for each of the
four commands above. Two implementations written apart agreeing is a check on
both of them. A Python implementation is also available as
`olympus-py verify-checkpoint` in [`clients/python`](../../../clients/python);
it also needs the path of a trusted OpenSSL 3.5+ executable (`--openssl`).

## What you must get independently

The verifier proves the bundle matches the key and the anchor **you supply**.
It cannot tell you whether those are the right ones. For a real bundle:

- **The key** must come from the node operator through a channel you trust
  (for example, published on their website, read out in a meeting, or in an
  earlier signed filing), not from the same email or folder as the bundle.
- **The anchor** must be a checkpoint you, or someone you trust, recorded
  earlier. If you have none yet, the first bundle you receive is UNANCHORED;
  record its size and root, and later bundles can be checked against it.
- **The time** in the bundle (`signed_at_unix`) is what the node claims. To
  prove the checkpoint existed by a given date, check its timestamp receipts
  (RFC 3161 or OpenTimestamps, or Sigstore Rekor on older checkpoints) as described in
  [`docs/reference/court-evidence.md`](../../../docs/reference/court-evidence.md) §3, steps 4–6.

The bundle format is specified in
[`docs/reference/checkpoint-bundle-schema.md`](../../../docs/reference/checkpoint-bundle-schema.md).
These files are copied from the shared test vectors in
`verifiers/test_vectors/checkpoint_bundle_v9_vectors.json`, and
`verifiers/javascript/test_reviewer_samples.js` fails if they drift from them or
if any command above stops giving the result shown.
