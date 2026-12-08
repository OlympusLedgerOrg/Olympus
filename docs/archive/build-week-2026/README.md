# OpenAI Build Week 2026 — archived submission material

Point-in-time documents written for the OpenAI Build Week 2026 submission
window, which closed **July 13, 2026**. They are kept as provenance for what
was claimed and when; none of them describe open work, and none is a
specification. Each carries an `ARCHIVED` banner.

| Document | What it was |
| --- | --- |
| [`BUILD_WEEK.md`](BUILD_WEEK.md) | The eligibility boundary: what predated the window and what was added inside it |
| [`CHANGELOG_BUILD_WEEK.md`](CHANGELOG_BUILD_WEEK.md) | Changelog scoped to the qualifying extensions only |
| [`DEVPOST_SUBMISSION.md`](DEVPOST_SUBMISSION.md) | Draft Devpost submission copy |
| [`BUILD_WEEK_VIDEO_SCRIPT.md`](BUILD_WEEK_VIDEO_SCRIPT.md) | Narration script for the demo video |

## The judge demo itself is retired

The judge-demo artifact was retired alongside these documents. Removed:

- `docs/JUDGES.md` — the five-minute walkthrough, asset names and SHA-256
  verification steps.
- `releases/README.md` — a description of the published demo assets.
- `.github/workflows/build-week-demo.yml` — built, smoke-tested and published
  the three platform binaries. It ran on every pull request touching
  `src-tauri/src/smt/**`, `src-tauri/src/zk/canonicalization.rs` or the
  `olympus-crypto` canonicalization and SMT sources, so a past event's binary
  was costing three cross-platform builds per matching pull request.
- `src-tauri/src/bin/olympus_smt_demo.rs` and its `[[bin]]` entry — the
  standalone binary.

Recover any of it from git history if the direction is revived. The
[judge-demo v3 release](https://github.com/OlympusLedgerOrg/Olympus/releases/tag/build-week-2026-demo-v3)
already published on GitHub is left in place; it is simply no longer rebuilt or
documented.

What the demo exercised is still covered without it: the transaction-bound SMT
backend by `src-tauri`'s own SMT and `api_*_db` tests, and fixed-image zkVM
canonicalization receipt verification by `src-tauri/src/zk/canonicalization.rs`
and `verifiers/rust/src/canonicalization.rs`, which both verify the committed
`proofs/zkvm/canonicalization/receipt-fixture.json`. That fixture stays — the
demo was one of several consumers, not its owner.

The current evaluation path is the desktop walkthrough in
[`docs/DEMO.md`](../../DEMO.md).

The former top-level `demo/` directory held only the video script (now here)
and a README of links into these documents, so it was removed rather than
left as a stub.
