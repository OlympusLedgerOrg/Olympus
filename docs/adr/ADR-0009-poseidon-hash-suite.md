# ADR-0009: Poseidon Hash Suite Contract (poseidon-bn254-v1)

**Status:** Superseded by ADR-0045 and ADR-0048 (Poseidon retired; ADR-0048 step 8 removed the implementation — no live code computes Poseidon and Poseidon-era artifacts are refused by name). Historical body below is unchanged.
**Date:** 2026-05-02  
**Authors:** Olympus Core Team  

---

## Context

Olympus uses the Poseidon hash function for all circuit-native commitments:
Merkle leaf hashes, internal node hashes, nullifiers, and membership commitments
inside Groth16 circuits. The parameters used are those from circomlibjs
(`poseidon_constants.json`), which match the circom `Poseidon` template used
in `merkleProof.circom` and `non_existence.circom`.

These parameters have been implicitly locked since the first circuit was written,
but were never formally documented. This ADR makes the contract explicit so that:

1. External verifiers (FPF, EFF, newsrooms) know exactly which parameter set
   to use when independently verifying a proof.
2. Future hash suite upgrades (e.g., Poseidon2) are introduced as a clean new
   versioned suite, not a silent replacement.
3. Every proof bundle self-declares which suite it was built with, so a
   3-year-old proof can always be verified against the correct parameters.

---

## Decision

Olympus defines the canonical in-circuit hash suite as **`poseidon-bn254-v1`**
with the following fully-pinned parameters. These parameters MUST NOT be changed.
Any future upgrade MUST introduce a new suite identifier (e.g., `poseidon2-bn254-v2`).

### Suite Parameters

| Parameter | Value |
|---|---|
| **Suite ID** | `poseidon-bn254-v1` |
| **Curve** | BN254 (also known as BN128, alt_bn128) |
| **Width** | t = 3 (capacity=1, rate=2) |
| **Arity** | 2 inputs per hash call |
| **Full rounds** | nRoundsF = 8 (4 before partial, 4 after) |
| **Partial rounds** | nRoundsP = 57 |
| **S-box** | x⁵ mod p (degree-5 power map) |
| **MDS matrix** | 3×3, from circomlibjs `poseidon_constants.json` |
| **Round constants** | From circomlibjs `poseidon_constants.json` (195 values for t=3) |
| **Constants source** | `circomlibjs/src/poseidon_constants.json`, entry C[1] (t-2=1) |
| **Field modulus (p)** | `21888242871839275222246405745257275088548364400416034343698204186575808495617` |

### Domain Separation

Domain tags are mixed into the inputs by double-hashing:
`Poseidon(Poseidon(domain_tag, input_a), input_b)`

| Context | Domain Tag | Encoding |
|---|---|---|
| Merkle leaf | `0` | `Poseidon(Poseidon(0, key), value)` |
| Merkle internal node | `1` | `Poseidon(Poseidon(1, left), right)` |

### Leaf Encoding

Before hashing, a leaf key/value pair is encoded as:
- `key`: the BLAKE3 hash of the record, reduced mod p (modular reduction, not truncation)
- `value`: the BLAKE3 hash of the canonical document bytes, reduced mod p

### Proof Bundle Metadata

Every proof bundle produced by Olympus MUST include the field:
```json
{ "hash_suite": "poseidon-bn254-v1" }
```

This allows a verifier to select the correct parameter set without inspecting
the circuit source code.

---

## Rationale

### Why not Poseidon2?

Poseidon2 offers ~2-4x fewer constraints per hash, which would reduce proving
time and ceremony cost. However:

- All current circuits, verifier artifacts, and test vectors are built around
  the v1 parameter set.
- The Groth16 trusted setup ceremony (pre-launch gate) produces keys that are
  circuit-specific. Switching hash functions means redoing the ceremony.
- The performance gain is not currently a bottleneck. Ingest throughput is
  the limiting factor, not constraint count.

Poseidon2 is **intentionally deferred**. When introduced, it will be a clean
new suite (`poseidon2-bn254-v2`), not a silent replacement of this one.

### Why pin the constants source explicitly?

The Poseidon parameter generation script (IAIK Grain PRNG) is deterministic
given its inputs. However, different implementations have historically used
slightly different constant orderings or indexing conventions. By pinning to
`circomlibjs/src/poseidon_constants.json` explicitly, we ensure that all
current verifier paths — the Rust hot path (`crates/olympus-crypto::poseidon`,
the vendored `crates/light-poseidon`, and `src-tauri/src/zk/poseidon.rs`) and
the JavaScript verifier (`verifiers/javascript/`) — use the identical
constant set. Cross-implementation parity is locked by the test in
`crates/olympus-crypto/src/poseidon.rs` that hashes the same inputs through
both `poseidon_hash` and `light-poseidon` and asserts byte equality.

---

## Consequences

### Positive
- External verifiers have a fully-specified, stable parameter set to implement against.
- A future Poseidon2 migration is a clean opt-in, not a breaking change.
- Proof bundles self-declare their hash suite — 3-year-old proofs remain verifiable.

### Negative
- We are locked to this parameter set for all existing proofs. This is intentional.

### Neutral
- No code changes required for existing functionality — this ADR documents
  what is already implemented.

---

## Test Vectors

The following test vectors MUST pass for any implementation claiming to
implement `poseidon-bn254-v1`. The authoritative in-repo known-value checks
are now the parity tests in `crates/olympus-crypto/src/poseidon.rs` (the
`poseidon_hash_matches_light_poseidon` case in particular), which lock our
hand-rolled implementation to `light-poseidon` byte-for-byte. The Python
`tests/test_poseidon_module.py` / `test_poseidon_parameter_parity.py`
suites cited in earlier revisions of this ADR were retired with the
Python FastAPI server in v0.9.0.

Additional Poseidon BN254 vectors are generated from the repository source
at `proofs/test_inputs/poseidon_vectors.js`.

---

## Migration Path (Future)

If Poseidon2 is ever adopted:

1. Introduce `poseidon2-bn254-v2` as a parallel suite alongside this one.
2. New circuits reference the new suite ID.
3. New proof bundles include `"hash_suite": "poseidon2-bn254-v2"`.
4. Old proofs with `"hash_suite": "poseidon-bn254-v1"` continue to verify
   against the v1 parameter set indefinitely.
5. Run a new Groth16 trusted setup ceremony for the v2 circuits.
6. Deprecate (but do not remove) v1 circuit artifacts after a transition period.

---

## References

- [Poseidon: A New Hash Function for Zero-Knowledge Proof Systems](https://eprint.iacr.org/2019/458.pdf)
- [circomlibjs poseidon_constants.json](https://github.com/iden3/circomlibjs/blob/main/src/poseidon_constants.json)
- [circom Poseidon template](https://github.com/iden3/circomlib/blob/master/circuits/poseidon.circom)
- ADR-0003: BLAKE3 domain-separated hashing (external/BLAKE3 hash suite)
- `crates/olympus-crypto/src/poseidon.rs` — canonical Rust implementation
  (parity-locked against `light-poseidon`)
- `crates/light-poseidon/` — vendored Light Protocol Poseidon, kept on
  ark-* 0.6 to match the workspace pin
- `src-tauri/src/zk/poseidon.rs` — desktop ZK-layer wrapper used by the
  Groth16 prover
