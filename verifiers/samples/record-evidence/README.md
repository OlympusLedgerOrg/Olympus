<!--
SPDX-FileCopyrightText: 2026 Olympus Contributors
SPDX-License-Identifier: Apache-2.0
-->

# Sample record evidence: is this document in the ledger?

This folder lets you check, on your own computer, that a specific document
was recorded in an Olympus ledger, without trusting Olympus or the person who
sent you the files. It takes about five minutes and needs only
[Node.js](https://nodejs.org/) 22 or later.

> **These files are samples, not evidence.** The signing key here is a fixed
> test key published in this repository, so anyone can make evidence that
> verifies under it. A real check uses evidence from a real Olympus node and a
> key you got through a channel you trust (see
> [What you must get independently](#what-you-must-get-independently)).

## What the evidence claims

When a document is recorded, Olympus computes its **content hash**: a short
fingerprint (BLAKE3) of the document's exact bytes. Change one byte and the
fingerprint changes. The fingerprint is added to the node's append-only log,
and from time to time the node signs a **checkpoint**: a fingerprint of the
whole log, signed with the node's key.

The evidence file holds the content hash, the path that connects it to a
checkpoint, and that checkpoint's signature. Verifying it answers:

1. **Is this my document?** The document's fingerprint must equal the content
   hash in the evidence.
2. **Is it in the log?** The path must lead from the document's entry to the
   checkpoint's fingerprint.
3. **Did the node sign that log?** The checkpoint's signature must verify
   under the node's key. It is SLH-DSA, a post-quantum signature scheme
   standardised by NIST as FIPS 205.

## The files

| File                        | What it is                                                              |
| --------------------------- | ----------------------------------------------------------------------- |
| `document.bin`              | The recorded document (here, just the text `content-1`).                |
| `evidence.json`             | The evidence for `document.bin`, as an Olympus node serves it.          |
| `other-document.bin`        | A different document that was never recorded.                           |
| `tampered-evidence.json`    | Evidence altered to claim `other-document.bin` was recorded instead.    |
| `checkpoint-public-key.hex` | The node's public key (the test key).                                   |
| `checkpoint.pin`            | A checkpoint you already trust, as `<number of records>:<fingerprint>`. |

## Run it

From the repository root:

```bash
cd verifiers/javascript
npm ci
KEY=$(cat ../samples/record-evidence/checkpoint-public-key.hex)
```

### 1. The recorded document

```bash
node verify.js verify-record --evidence ../samples/record-evidence/evidence.json \
  --pq-public-key "$KEY" --document ../samples/record-evidence/document.bin
```

The last line should start with `INCLUDED_AS_OF (shard files, checkpoint size 5 root ...`
and the command exits with status `0`. Each `OK` line above it is one check
that passed. The `--` line for step 5 means you have not yet tied the
checkpoint to one you trust (see command 4).

### 2. The wrong document

```bash
node verify.js verify-record --evidence ../samples/record-evidence/evidence.json \
  --pq-public-key "$KEY" --document ../samples/record-evidence/other-document.bin
```

Expect `INVALID document_mismatch: [1/5 document] ...` and exit status `1`. The
evidence is genuine, but it is for a different document than the one you hold.

### 3. Evidence altered to claim the wrong document

```bash
node verify.js verify-record --evidence ../samples/record-evidence/tampered-evidence.json \
  --pq-public-key "$KEY" --document ../samples/record-evidence/other-document.bin
```

Expect `INVALID record:root_mismatch: [3/5 inclusion] ...` and exit status `1`.
Someone rewrote the evidence so that its content hash matches
`other-document.bin`, and even recomputed the entry to match. The path no
longer leads to the fingerprint the node signed, so the forgery is caught.

### 4. Tie it to a checkpoint you trust

```bash
node verify.js verify-record --evidence ../samples/record-evidence/evidence.json \
  --pq-public-key "$KEY" --document ../samples/record-evidence/document.bin \
  --checkpoint "$(cat ../samples/record-evidence/checkpoint.pin)"
```

The result ends with `checkpoint pinned)`. Without this step, the evidence
shows the node signed a log containing your document, but a dishonest node
could sign different logs for different people. Pinning a checkpoint you
already trust (for example one that
[`verify-checkpoint`](../checkpoint-bundle/) reported as `VALID`) closes that
gap.

## What the results mean

| Result           | Exit | Meaning                                                                   |
| ---------------- | ---- | ------------------------------------------------------------------------- |
| `INCLUDED_AS_OF` | 0    | The document is in the log the node signed at the named checkpoint.       |
| `INVALID`        | 1    | Something does not match or was altered. The line names the failed check. |
| `MALFORMED`      | 2    | The evidence is not in the expected format, or an argument is wrong.      |

The result is called `INCLUDED_AS_OF`, not `VALID`, because it is only as
strong as the checkpoint it names. It always says which checkpoint, and
whether you pinned it.

## Check it a second way

The same check is implemented separately in Rust. With
[Rust](https://rustup.rs/) installed, from the repository root:

```bash
cd verifiers/rust
cargo build --release --locked --bin olympus-verifier
./target/release/olympus-verifier verify-record \
  --evidence ../samples/record-evidence/evidence.json \
  --pq-public-key "$(cat ../samples/record-evidence/checkpoint-public-key.hex)" \
  --document ../samples/record-evidence/document.bin
```

It prints the same result and exits with the same status for each command
above.

## Checking a real record

1. Compute the document's content hash, or let the verifier do it with
   `--document`. With [`b3sum`](https://github.com/BLAKE3-team/BLAKE3):
   `b3sum --no-names <document>`.
2. Fetch the evidence from the node. No account is needed:

   ```bash
   curl -sS --fail-with-body "<node URL>/monitor/proof/<content hash>" > evidence.json
   ```

   If `curl` reports an HTTP error, `evidence.json` holds the node's error
   response instead of evidence; `cat evidence.json` shows its `detail`.
   A `503` means the node cannot give evidence for this record now. If
   the record was committed recently and no checkpoint covers it yet, or
   the node is busy, try again later. A `503` is also the answer for a
   record the snapshot tree never covers (a legacy row, or one from the
   retired Poseidon tree); the response's `detail` says which. A `404`
   means the node has no record with that content hash.

3. Run command 1 above with your files, and command 4 once you hold a
   checkpoint you trust.

If the document was declared as JSON when it was submitted, Olympus records
its canonical form (keys sorted, text normalised, a fixed number format), so
the original file's bytes may hash differently. Leave out `--document` and
compare the content hash yourself against the canonical bytes.

## What you must get independently

The verifier proves the evidence matches the key, and optionally the
checkpoint, that **you supply**. It cannot tell you whether those are the
right ones:

- **The key** must come from the node operator through a channel you trust,
  not from the same email or folder as the evidence.
- **The checkpoint** you pin must be one you, or someone you trust, recorded
  or verified earlier.
- **The time** in the result (`signed_at_unix`) is what the node claims. To
  prove the record existed by a given date, check the checkpoint's timestamp
  receipts as described in
  [`docs/reference/court-evidence.md`](../../../docs/reference/court-evidence.md) §3, steps 4–6.

The sample files are generated by
`verifiers/javascript/test_record_samples.js` from the shared test vectors,
and that test fails if they drift or if any command above stops giving the
result shown.
