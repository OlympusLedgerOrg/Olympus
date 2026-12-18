<!-- SPDX-FileCopyrightText: 2026 Olympus Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Checkpoint v6 differential corpus

Cross-runtime differential test corpus for the checkpoint v6 verifiers
(SLH-DSA-SHA2-256s + BLAKE3 snapshot tree, ADR-0048 step 4): identical
positive and malformed fixtures fed to the JavaScript, Rust and Python
verifiers, with one machine-readable expectation record.

## What is committed, and what is generated

The generated corpus is ~9.8 MB (Layer A `corpus_a.json` ~4.4 MB; 73 raw
Layer B/C files ~5.5 MB), almost all of it 29,792-byte SLH-DSA signatures.
It is **not committed**. Instead this directory commits:

- `manifest.json` — the expectation record: per-fixture class, layer,
  runtime applicability, expected verdict and reason code, status, and
  SHA-256/byte size of every generated raw fixture plus the generated
  `corpus_a.json`. Expectations live here, not only in prose.
- `generate_corpus_a.js` — deterministic Layer A generator (69 fixtures).
- `generate_raw_corpus.js` — deterministic Layer B/C generator (73 files).

Both generators are repo-relative, use only fixed published test seeds
(SLH-DSA `[1;32][2;32][3;32]`, randomizer `[4;32]`, other key
`[5;32][6;32][7;32]`, Ed25519 secret `fill(9)` for the superseded-schema
and injected-`ed25519` fixtures only — the same test keys as the
committed vectors), and reproduce the pinned hashes byte-identically.
Regeneration is the reviewable artefact; a hash mismatch is a corpus change
and must update `manifest.json` in the same PR.

## Layers

- **Layer A (69 fixtures, three-runtime, library level).** One materialised
  source (`corpus_a.json`, integers as decimal strings) decoded identically
  by each runtime's `verify_checkpoint` / `verify_record` surface. Classes
  P1–P4 and N1–N23 with subcases: signature/key faults, wrong suite, wrong
  or empty FIPS 205 context, zero signature/key, field/tree/record faults,
  boundary sizes and indices, and cross-context replay (SBT, trust-list
  genesis, digest swap, domain mutation).
- **Layer B (38 fixtures, JavaScript bundle CLI only).**
  `verify.js verify-checkpoint` over raw bundle v9 bytes: schema
  (superseded v8/v7/v6 refused by name as UNANCHORED), unknown / missing
  fields (including an injected `ed25519` block), hex and canonical-u64
  encoding, duplicate JSON keys and other raw-byte JSON faults,
  digest/anchor tamper. The Rust and Python bundle parsers are asserted
  against the committed v9 vectors, not this raw corpus, so this layer
  stays single-runtime here.
- **Layer C (35 fixtures, Rust evidence CLI only).** Format-3 evidence
  through `olympus-verifier verify-canonicalization`: the same encoding
  classes against the evidence parser, plus evidence-specific faults.
  There is no JavaScript or Python evidence surface.

Verdict vocabulary: `ACCEPT`, `REJECT` (with reason code where the runtime
has one), `MALFORMED` (shape/encoding fault before or outside the
reason-code vocabulary). CLI exit codes map 0/1/2 to those three.

## Provenance (2026-12-10 run)

37 of 40 plan classes were run: JavaScript and Rust from main `468ffb3`,
Python from draft PR #2090 head `e55f80c` (merged since, as `2221a187`).
Layer A: all 11 positives accepted in all three runtimes, no negative
accepted anywhere, zero critical (accept/reject or intermediate-digest)
divergences, intermediates byte-identical wherever computable. The findings
that shape this corpus's statuses:

- **JS duplicate JSON keys (N28b–d)** — the bundle parser accepted
  duplicate-key bundles (the run's only accept-of-negative). Expectation is
  `MALFORMED`; status `pending-js-fix` until the parallel JS fixes PR lands.
- **JS integer width (N13-size-u64max-record, N15-signed-negative)** —
  `Number(size)` rounding and a catch-all in `checkSignature` produced the
  wrong verdict class. Expectations assume the parallel JS fixes PR;
  status `pending-js-fix`.
- **N17 sibling flips** — expectation corrected to
  `append:prior_root_mismatch` (unanimous in all three runtimes; the
  prior-root fold fires before the append fold). This correction is the
  only fixture-content change from the run corpus; fixture fields are
  byte-identical, so the pinned `corpus_a.json` hash differs from the run's.
- **N25f extra top-level evidence field** — decided in audit slice 4
  Leg D: `MALFORMED`. The Rust top-level `Evidence` struct is
  `deny_unknown_fields` with a typed allowlist for the served-body fields
  (`contentHash`/`proofKind`/`checkpointTreeSize`/`anchoring`/
  `checkpointId`/`serverReportsValid`), cross-checked against the signed
  checkpoint; anything else refuses. Status `locked`.
- **Out-of-domain size class (G4/G5)** — decided in audit slice 4 Leg D:
  a negative or over-u64 `size` is `MALFORMED` at u64 decode in every
  runtime (the bundle parsers already agree); `append:index_mismatch` is
  reserved for in-domain sizes whose append index/path mismatches. Rust
  already refuses `MALFORMED`; the JS/Python library `verifyCheckpoint`
  still returns `append:index_mismatch`, so `N13-size-negative` and
  `N13-size-over-u64` are `pending-js-fix` until those legs align.

## Not run / not locked

Recorded machine-readably in `manifest.json` (`not_run`):

- **P8 / N32 quorum** — #2092 unmerged; no per-runtime quorum verifiers.
- **N31 trust authorisation** — ADR-0041 amendment (#2077) closed unmerged.
  The static-pin claimed-time split (Slice 3 H2) is implemented and
  unit-tested in the desktop credential verifier (backdated into a closed
  window: rejected fresh, historical labelled claimed-time, pin removal
  rejects entirely, future `issued_at` rejected); no three-runtime
  fixture surface for pin windows yet.
- **P5 producer capture** — P5 is a labelled substitute bundle assembled
  from committed vectors, not captured from a running node.
- **P6 CLI accept** — `verify-canonicalization` is a composite (RISC Zero
  receipt + evidence); no committed receipt matches the evidence leaf's
  `value_hash`, so the CLI cannot accept P6 with any available receipt.
  Library-level accept is covered by the Rust unit test
  `inclusion_under_signed_root_accepts_the_committed_digest`. Status
  `known-cli-limitation`.
- **N14 non-UTF8 shard** and **N20 reverse direction** (checkpoint
  signature at the SBT verifier) — no identical cross-runtime surface.

## Running

JavaScript (wired into `npm test` in `verifiers/javascript`):

```bash
cd verifiers/javascript && npm ci && npm test
# or just this corpus:
node test_checkpoint_v6_differential.js
```

The runner regenerates both corpora into a temp directory, asserts the
pinned SHA-256 values, asserts every locked Layer A verdict/reason code
in-process and every locked Layer B verdict through the `verify.js` CLI,
and skips the five `pending-js-fix` fixtures with a loud report (printing
their current verdicts and the pending count) until the JS fixes PR merges,
at which point their status must flip to `locked`. Generation signs ~15
SLH-DSA checkpoints and takes on the order of a minute on a small machine;
set `OLYMPUS_DIFFERENTIAL_CORPUS_DIR` to a pre-generated directory
(containing `corpus_a.json` and `corpus_raw/`) to skip regeneration —
hashes are still asserted.

Manual regeneration:

```bash
node verifiers/test_vectors/checkpoint_v6_differential/generate_corpus_a.js [out.json]
node verifiers/test_vectors/checkpoint_v6_differential/generate_raw_corpus.js [out-dir]
```

(Requires `npm ci` in `verifiers/javascript` first; the generators resolve
`@noble/*` from that pinned `node_modules`.)

## Follow-ups (not in the corpus PR)

- Flip `pending-js-fix` fixtures to `locked` when the JS fix merges; the
  runner reports if one starts passing early. Currently pending: the two
  out-of-domain-size fixtures above (JS and Python library alignment).
- Python and Rust Layer A harnesses over this same manifest, and a Rust
  Layer C harness, to make the lock three-runtime in CI. The Python
  verifier has merged (#2090) and its CI leg already sets
  `OLYMPUS_TEST_OPENSSL` on Ubuntu 26.04 / OpenSSL 3.5, but no harness
  consumes this manifest yet, so the three-runtime CI lock is not active.
- Add P8/N31/N32 when #2092 and the ADR-0041 amendment land; replace the
  P5 substitute with a producer-captured bundle; generate a matched
  receipt+evidence pair for a CLI-level P6.
