# Test vectors

Golden vectors shared by the Rust, JavaScript and Python verifiers. Most files
are regenerated from the canonical Rust implementation by an example named in
the test that reads them; `checkpoint_v6_differential/` has its own README.

Two files here are fixtures for external consumers rather than generated
output. Both are gated in CI:

- `federation_event_v1.json` (ADR-0042 §4 fixture) is recomputed from live
  primitives and signature-verified by `verifiers/rust/tests/vector_conformance.rs`,
  and its canonical payload is pinned against the live encoder by
  `crates/olympus-crypto/tests/vector_conformance.rs`.
- `end_to_end.json` is a **legacy** full-stack vector for the pre-SMT binary
  Merkle pipeline: canonicalize a record, hash it, build a Merkle proof, commit
  the root to a legacy ledger entry, verify. `record_hash_hex` and the
  `ledger.*` fields came from the retired Python pipeline and no current
  implementation reproduces them (`record_hash_hex` is not
  `BLAKE3(canonicalized_bytes)`). The canonicalization leg is re-derived in
  `crates/olympus-crypto/tests/vector_conformance.rs`, the `merkle.*` and
  `proof.*` legs in `verifiers/rust/tests/vector_conformance.rs`, and the whole
  file is BLAKE3-pinned there, so any edit fails CI. New integrations should
  use the SMT and snapshot fixtures in `vectors.json`.
