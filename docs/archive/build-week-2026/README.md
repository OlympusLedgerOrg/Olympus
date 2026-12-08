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

## What is deliberately *not* archived

The judge-demo artifact is still live, so its operational docs stay in place:

- [`docs/JUDGES.md`](../../JUDGES.md) — the five-minute walkthrough, asset
  names and SHA-256 verification for the
  [judge-demo v3 release](https://github.com/OlympusLedgerOrg/Olympus/releases/tag/build-week-2026-demo-v3),
  which is still published and still referenced by
  [`docs/DEMO.md`](../../DEMO.md).
- [`releases/README.md`](../../../releases/README.md) — what those release
  assets are.
- [`.github/workflows/build-week-demo.yml`](../../../.github/workflows/build-week-demo.yml)
  and `src-tauri/src/bin/olympus_smt_demo.rs` — the workflow still builds and
  smoke-tests that binary on pull requests touching the SMT or
  canonicalization, which is what keeps the published demo from rotting.

Retiring that artifact as well is a separate decision; it would remove a
workflow that currently runs three cross-platform builds per matching pull
request, and would leave `docs/DEMO.md` without the binary path it offers.

The former top-level `demo/` directory held only the video script (now here)
and a README of links into these documents, so it was removed rather than
left as a stub.
