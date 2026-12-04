# Verifier-gate brief — ADR-0047 §4 and §5

> **Status:** open — design input for the PR after ADR-0047 is accepted.
> **Authority:** [ADR-0047](../adr/ADR-0047-post-quantum-requirements-per-artifact-class.md)
> §4 and §5; if this brief and the ADR disagree, the ADR wins.
> **Question it answers:** what has to be true before any post-quantum leg is
> emitted, and how do we know a verifier actually enforces it rather than
> accepting the label? No code here — the implementation is its own
> crypto-sensitive PR, under top-tier review.

## 1. The gate in one paragraph

A post-quantum leg only counts if a verifier **(a)** refuses any suite weaker
than the class's minimum and **(b)** pins the post-quantum key from an
authenticated directory. Both halves are required, and any uncertainty is a
refusal (fail-closed). Today the gate is not urgent because nothing emits; it is
a **precondition** so the feature cannot be switched on first. The feature stays
off until the gate lands.

## 2. The two bypasses the gate closes

- **Route one, after the machine exists.** An attacker recovers an Ed25519 private
  key from a public key recorded today, builds a fresh classical-only envelope
  over the same digest, and sends it. Closed by the minimum-suite half.
- **Route two, the day the feature is enabled.** An attacker keeps an honest
  hybrid envelope and replaces only the post-quantum key and its signature; the
  signed message covers the suite and the algorithm list, not the key bytes.
  Closed by the pinned-key half. The Rust hybrid API already requires both
  trusted keys. The live paths still reject hybrid suites.

Neither half is optional: one without the other leaves one route open.

## 3. What "done" means (acceptance criteria)

Every named verifier is updated and tested in the same PR:

- `crates/olympus-manifest` header/Sidecar path, and the CLI `dataset verify`;
- `src-tauri` signed-request middleware;
- the JavaScript verifier, which currently reads keys from the bundle it is
  checking;
- the CLI trust input: the public key, not the self-consistent key identifier.

Proposed test names (the ADR's gate is satisfied when these exist and pass):

- a classical-only envelope is refused for an artifact class whose minimum is
  hybrid;
- a substituted post-quantum key is refused by the pinned key;
- an unknown artifact class is refused, not defaulted;
- a weaker suite is refused where the class requires a stronger one;
- the JavaScript verifier rejects a key that is not in the trusted directory.

Also required before emission: both vector sets agree across Rust and JavaScript
on accept/reject, including a golden digest for the checked statement, and the
keys come from an authenticated directory rather than the artifact itself.

## 4. What this brief does not include

- No code, no dependency, no algorithm choice — the ADR decides the algorithms;
- no hash widening and no 128-bit post-quantum claim (`§3`: ~2^85 is the ceiling
  until the ledger hash itself is widened, a separate ADR);
- no emission behind a default feature — `experimental: true` and the feature off
  until the gate lands;
- no SLH-DSA on per-request or per-record paths, and no KEM used as identity.

## 5. Ordering and blockers

1. ADR-0047 accepted.
2. The owner approves each new dependency and its audit posture.
3. The gate lands and its tests pass in every verifier, Rust and JavaScript.
4. Vectors and cross-language parity pass.
5. ADR-0038 is amended to the hybrid KEM; only then may anything emit, still
   behind `experimental: true` and off by default.

Stop and report rather than proceed if either holds: the minimum-suite policy
cannot be enforced in the JavaScript verifier without an authenticated directory
(a self-attested bundle re-opens route two), or the dependency cannot be approved.

## 6. Review

Crypto-sensitive: its own PR, top-tier review, never mixed into a docs PR
(`AGENTS.md`).
