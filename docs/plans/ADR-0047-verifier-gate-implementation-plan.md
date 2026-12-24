# Implementation plan — the ADR-0047 verifier gate

> **Status:** draft. ADR-0047 was accepted on 2026-12-06, so this plan is no
> longer blocked on it. No code here yet.
> **Authority:** [ADR-0047](../adr/ADR-0047-post-quantum-requirements-per-artifact-class.md)
> §4 and §5, and the [gate brief](ADR-0047-verifier-gate-brief.md). Where this
> plan and those disagree, they win.
> **Goal:** make a post-quantum leg count only when every verifier enforces the
> class's minimum suite *and* pins the key from an authenticated directory — in
> one crypto-sensitive PR, with the feature off until it lands.

## Non-goals

- Algorithm selection follows ADR-0046 and the per-artifact policy in ADR-0047.
- No hash widening and no 128-bit claim (`§3`: ~2^85 is the ceiling).
- No default-on behaviour, no migration, no wire-format or hash-layout change.
- No SLH-DSA on per-request or per-record paths; no KEM used as identity.

## The gate PR — one crypto-sensitive PR

The brief requires every named verifier to be updated and tested **in the same
PR**: a PR that teaches only the Rust side to pin keys leaves the JavaScript side
trusting the artifact's own key, which is exactly the route the gate exists to
close. So the key directory and every verifier change ship together, not as a
stack.

What that PR contains, all descriptions, no code:

| Step | Change | Review | Must prove before merge |
|------|--------|--------|-------------------------|
| Key directory | An authenticated directory of trusted post-quantum keys, plus the per-artifact-class minimum suite carried as data. | **Crypto-sensitive — top-tier review.** | An unknown artifact class is refused; a weaker suite is refused where a stronger one is required. |
| Rust header / Sidecar path | The header verifier stops trusting the key it is validating and requires the directory's key. | Crypto-sensitive — top-tier review. | A substituted post-quantum key is refused (route two). |
| Signed-request middleware | The middleware passes the pinned key through and demands the class's suite; it keeps failing closed on a hybrid suite until the feature is enabled, and must not be left admitting a classical-only envelope. | Crypto-sensitive — top-tier review. | A classical-only envelope is refused for an evidence class (route one). |
| JavaScript verifier | The verifier stops treating the bundle's own key as trusted and reads the same directory. | Crypto-sensitive — top-tier review. | A key not in the directory is rejected. |
| CLI `dataset verify`, trust input, and vectors | The CLI's `dataset verify` and its trust input verify against the authenticated directory rather than the key identifier the artifact carries; Rust and JavaScript agree on accept/reject vectors, including a golden digest for the checked statement. | Crypto-sensitive — top-tier review. | The CLI rejects a key not in the directory; both vector sets agree, and the checked-statement digest is golden. |

The whole PR is crypto-sensitive and gets top-tier review. It is larger than the
usual PR, and the usual guidance is to keep PRs under ~400 lines: if it exceeds
~800 changed lines, **ask the owner before opening it**. Do not split the
verifier changes to get under the limit, and never split the key directory from
the verifiers that read it — a directory with no consumer enforces nothing and a
consumer with no directory trusts the artifact.

Dependencies, if any, are approved by the owner before this PR merges (see
below). The feature stays off for the whole PR.

## What follows, as separate PRs

1. **ADR-0038 amendment** — amend the KEM decision to the hybrid KEM. Docs only,
   so it is its own docs PR after the gate merges; it changes no code and no
   hash.
2. **Emission enablement** — only after both of the above, and still behind the
   existing experimental switch and a staged rollout. This is a later,
   crypto-sensitive PR of its own; it is not part of the gate PR.

## Dependency and review gates

- The owner approves each new dependency and its audit posture **before** the gate
  PR introduces one; a dependency that cannot be approved stops the plan.
- The gate PR is crypto-sensitive and needs top-tier review; so does the
  key-directory step inside it, and so does the later emission PR.
- If the JavaScript verifier cannot enforce the minimum suite without an
  authenticated directory, **stop and report** — a self-attested bundle re-opens
  route two, and shipping it would be worse than not shipping the gate.

## Rollout

- Leave the feature off by default; do not emit behind a default feature, and do
  not emit in the gate PR at all.
- Emission waits for ADR-0038's amendment and then starts behind the existing
  experimental switch, staged.
- Rollback is flipping the feature off; there is no migration and no stored state
  to unwind.

## Verification per PR

- The gate PR: `node tools/verify-gate/verify.mjs` on the diff, the standard
  workspace checks (`cargo nextest`, Clippy, frontend typecheck), the named tests
  from the brief in both live verifiers and the CLI, and both vector sets.
- The ADR-0038 amendment: the docs gate only, since it changes no code.
- The emission PR: the full crypto checks above, with top-tier review.

This plan starts only after ADR-0047 is accepted and the dependency approval is
in hand, so no work begins on a pending decision.
