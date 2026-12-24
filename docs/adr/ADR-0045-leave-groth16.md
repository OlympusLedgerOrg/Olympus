# ADR-0045: Leave Groth16 — signed plain Merkle paths replace every Circom circuit

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-02
**Supersedes (on acceptance):** the Groth16 half of ADR-0040; the
`federation_quorum` "next-phase" posture in `src-tauri/Cargo.toml`.

## Context

Olympus still carries four Circom circuits proven with Groth16 over BN254
(`proofs/circuits/`). Olympus is retiring Groth16, including RISC Zero's
wrapper, because the classical BN254 pairing does not meet the archival
post-quantum requirement. This ADR decides how each circuit leaves.

Two facts frame the decision.

**The ceremony is single-party.** All four signed manifests record one
ceremony, `olympus-dev-2026-06-30`, with exactly one contributor,
`olympus@Anthony-Laptop`, who is also the coordinator
(`proofs/keys/manifests/*_manifest.json`, `ceremony_id` and `contributions[0]`).
A Phase-2 ceremony is sound only if at least one contributor destroyed their
toxic waste, so today every Groth16 statement Olympus emits is exactly as
trustworthy as that one machine. Only two vkeys are committed
(`document_existence`, `non_existence`). The unified and `federation_quorum`
vkeys are gitignored placeholders (`.gitignore:88-96`). The
`federation_quorum` manifest describes a circuit that no longer exists
(`proofs/keys/PROVENANCE.md`, "superseded by a circuit change"). Staying on
Groth16 therefore means running a real multi-party ceremony first.

**Every live Groth16 proof sits beside a BJJ signature over the same facts.**
Checkpoints already carry a BJJ statement signature, an ADR-0031
`TransitionAttestation` with its plain append path, and an ADR-0044
`SmtRootAttestation`. Per-record bundles already carry the BJJ
`snapshot_sig`. The question for each circuit is what the proof adds on top of
those, and whether its zero-knowledge property hides anything that is not
already published next to it.

The answers below were taken from the source, not from tooling summaries.
Line numbers are against `origin/main` at `ec340c9b`.

## What each proof binds today

### `document_existence`

The circuit (`proofs/circuits/document_existence.circom`) has public inputs
`root, leafIndex, treeSize` (`:49-51`, `:115`) and private inputs `leaf,
pathElements, pathIndices` (`:54-56`). It proves that `pathIndices` encode
`leafIndex` (`:63-79`), that `leafIndex < treeSize` when `treeSize > 0`
(`:89-102`), and that folding the private `leaf` over the path gives `root`
(`:104-110`) with the `OLY:NODE`-equivalent domain tag 2
(`proofs/circuits/lib/merkleProof.circom:10-24`). When `treeSize = 0` the bound
is off and the verifier must enforce the empty root (H-2, `:81-86`,
`src-tauri/src/zk/verify.rs:176-199`).

It is used in three places.

1. **Own-checkpoint proofs.**
   `src-tauri/src/anchoring/own_checkpoint.rs:993-1048` proves existence of
   `snap.original_root` (`:1005`) at `snapshot_index` in the snapshot tree.
   `validate_canonical_snapshot` has already required that this leaf is the
   canonical last leaf, `snapshot_index == snapshot_size - 1`
   (`:1126-1134`, `:1170-1172`), rebuilt the root from every stored leaf
   (`:1174-1187`) and verified the ingest snapshot signature (`:1243-1247`).
   The same row then stores that exact leaf and its exact path as
   `transition_leaf` and `transition_path` (`:351-354`), BJJ-signed through the
   `TransitionAttestation` (`:340-347`).

2. **Federation gossip and verification.** The wire envelope carries
   `groth16_proof`, `public_signals` and `append_transition`
   (`src-tauri/src/federation/checkpoint.rs:19-38`, `:56-62`).
   `verify_and_store` checks the BJJ statement signature, then the append
   transition with its plain path, then the proof
   (`src-tauri/src/federation/verify.rs:138-143`, `:226-233`).
   `verify_checkpoint_proof` binds `signals[0]` to `ledger_root` and `signals[2]`
   to `tree_size` (`:524-551`) and applies H-2 (`:558`). It does **not** bind
   `signals[1]` (`leafIndex`) to anything. A null proof is rejected
   (`:39-48`).

3. **Record bundles and checkpoint bundles.**
   `GET /ingest/records/hash/{hash}/zk_bundle`
   (`src-tauri/src/api/ingest/mod.rs:355-358`) proves the record's
   `original_root` at its `snapshot_index` (`src-tauri/src/api/ingest/zk_bundle.rs:151-158`)
   and returns the proof together with `original_root`, `snapshot_root`,
   `snapshot_index`, `snapshot_size` and `snapshot_sig` in clear (`:28-40`,
   `:160-170`). That signature is a BJJ signature over a Poseidon fold of
   exactly `(snapshot_root, leaf, leaf_index, tree_size, content_hash,
original_root)` (`src-tauri/src/zk/snapshot.rs:130-148`, V2 adds
   `signed_at` at `:162-186`). The checkpoint bundle, schema
   `olympus-checkpoint-bundle/v4`, carries a `groth16` block next to the
   `append_transition` block, which already ships `appended_leaf_hex` and the
   depth-20 `path` in clear (`src-tauri/src/api/checkpoint_bundle.rs:39-62`,
   `:481`, `:510-525`, `:555-566`).

**What the proof adds beyond the signatures and attestations:** nothing a
relying party can use. The private witness (`leaf`, path) is published
verbatim beside the proof in every one of the three uses: as
`transition_leaf`/`transition_path` on the checkpoint and gossip envelope, and
as `original_root` in the record bundle. The record bundle omits only the path,
and the path is a deterministic function of the stored leaves. Anyone who holds
the leaf and path can fold them and get a strictly stronger statement than the
proof gives, because the proof hides which leaf it is about. The proof also
cannot add any trust the signer does not already have: whoever signs a root
can always build a depth-20 tree with some leaf under it and prove it, so
against a malicious signer the proof is vacuous.

**Is zero-knowledge needed?** No. Nothing it hides is secret.

### `non_existence`

The circuit (`proofs/circuits/non_existence.circom`) has public inputs
`root, keyHash` (`:38-39`, `:119`). It proves a private 32-byte key, whose
bits drive the path (`:52-75`) and whose Poseidon hash is `keyHash`
(`:84-104`), sits at an empty (zero) leaf under `root` (`:110-116`).

Both routes already refuse it with `501`. `/zk/verify` returns
`non_existence_unsupported_error` (`src-tauri/src/api/zk/mod.rs:330`), and
`/zk/prove` refuses it before any artifact lookup (`:578-583`). The reason is
recorded at `:78-97` (OLY-H2): `root` is caller-supplied and bound to no signed
checkpoint, so the proof means only "absent from some tree the prover chose".
Anchored absence is already served as a plain BLAKE3 proof against the signed
`SmtRootAttestation` root by `GET /monitor/proof/blake3/absence`
(`src-tauri/src/api/monitor/proof_blake3.rs:316-426`). The only remaining
consumer is the UI's type union, which still names it
(`app/public-ui/src/lib/api/zk.ts:9`) and documents that the server refuses it
(`app/public-ui/src/hooks/useAuditProof.ts:7-10`).

**Beyond the attestations:** nothing; it is not reachable. **Zero-knowledge
needed:** the only hidden value is the key, and the absence path is useless
to a relying party who does not already know the key it cares about.

### `unified_canonicalization_inclusion_root_sign`

The circuit (`proofs/circuits/unified_canonicalization_inclusion_root_sign.circom`)
has public inputs `canonicalHash, merkleRoot, ledgerRoot, treeSize,
ledgerKeyHash` (`:128-133`, `:315`). It proves three chained facts:

1. `canonicalHash` is the domain-3 Poseidon chain over `sectionCount`, the
   lengths and the section hashes, each bound to its private section
   (`:171-217`);
2. `canonicalHash` is a leaf of a depth-20 Merkle tree with root `merkleRoot`
   at an index below `treeSize` (`:221-262`);
3. `merkleRoot` is the leaf at a private 32-byte key, whose Poseidon hash is
   `ledgerKeyHash`, in a depth-256 Poseidon SMT with root `ledgerRoot`
   (`:265-311`).

Under ADR-0040 it is the inclusion half of a composite.
`/zk/verify` with `unified_canonicalization_inclusion_root` checks H-2
(`src-tauri/src/api/zk/mod.rs:344`), verifies the RISC Zero receipt and
requires its derived commitment to equal signal 0
(`:363-365`, `src-tauri/src/zk/canonicalization.rs:140-149`), checks the
caller's `sourceCommitment` (`src-tauri/src/api/zk/mod.rs:366`), then runs the
Groth16 pairing (`:367-375`).

Nothing in that path compares `merkleRoot` or `ledgerRoot` with a signed
checkpoint. Both are free witness fields at proving time
(`src-tauri/src/api/zk/parse.rs:129-134`), and ADR-0040 itself defers
checkpoint authentication to "the existing Rust layer" (ADR-0040,
"Verification and trust boundaries", step 7). The roots Olympus does sign are
the depth-20 Poseidon snapshot root (`ledger_root`) and the BLAKE3 CD-HS-ST
shard subtree root (ADR-0044). A depth-256 Poseidon SMT whose leaves are
depth-20 Merkle roots is not among them. The unified vkey is a gitignored
placeholder in a fresh checkout (`.gitignore:88-91`;
`src-tauri/src/zk/verify.rs:224-231`), and no UI consumer exists:
`ZkCircuit` lists only `document_existence` and `non_existence`
(`app/public-ui/src/lib/api/zk.ts:9`).

**Beyond the attestations:** as wired, the inclusion half proves membership in
roots that nothing Olympus signs, so it adds nothing a relying party can tie to
the ledger. The receipt is what carries the real content.

**Is zero-knowledge needed?** For the source document, yes, and the RISC Zero
receipt already provides it: the source bytes are private guest input
(ADR-0040, "Decision"). For the inclusion half, no. The leaf it hides behind
`canonicalHash` is a deterministic function of the journal's public
`canonical_digest` and `canonical_len` (ADR-0040, "Binding the journal to
Groth16"; `src-tauri/src/zk/canonicalization.rs:155-175`). What the Groth16
proof keeps private are sibling hashes and the SMT key. Sibling hashes are
commitments to other records that the ledger already serves through the
monitor proof endpoints, and the key is a record key, not document content.

### `federation_quorum`

The circuit (`proofs/circuits/federation_quorum.circom`) proves at least
`threshold` of a public signer set produced BJJ signatures over one message
without revealing which ones (`:3-13`). It is compiled only under the
`quorum-circuit` feature (`src-tauri/Cargo.toml:49-58`), never had a real
ceremony (`proofs/keys/PROVENANCE.md`), and its verifier is unreachable without
that feature (`src-tauri/src/zk/verify.rs:79-153`). Issuance builds it only as
a best-effort extra (`src-tauri/src/api/credentials/quorum.rs:198-208`), and the
same comment calls the explicit signature set "the authoritative check". The
stored proof has no reader (`src-tauri/src/api/credentials/types.rs:72-79`).

**Beyond the attestations:** nothing; the explicit signature set is
authoritative (AGENTS.md, "Quorum signatures are domain-separated").
**Zero-knowledge needed:** the privacy goal is hiding which members signed,
but the node already persists every co-signature per credential in
`credential_quorum_signatures` (`migrations/0032_add_credential_quorum.sql:75-88`).
The hiding property protects nothing the server does not already store in
clear.

## Decision

Olympus removes Groth16 and all Circom circuits. No circuit moves to a RISC
Zero receipt. The only RISC Zero proof that remains is the existing ADR-0040
canonicalization receipt, kept succinct-only.

| Circuit                                        | Decision                                      | Replacement                                                                                                                                                        |
| ---------------------------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `federation_quorum`                            | **(a) drop**                                  | None. The explicit BJJ signature set (`crate::quorum`) is already authoritative.                                                                                   |
| `non_existence`                                | **(a) drop**                                  | None needed. Anchored absence is `GET /monitor/proof/blake3/absence` (ADR-0044).                                                                                   |
| `document_existence`                           | **(b) plain Merkle path + BJJ attestations**  | Checkpoints: the ADR-0031 append transition alone. Records: the depth-20 path plus `snapshot_sig`, and optionally a BLAKE3 SMT proof against ADR-0044.             |
| `unified_canonicalization_inclusion_root_sign` | **(b) plain path, composed with the receipt** | RISC Zero canonicalization receipt (unchanged guest) plus a plain BLAKE3 SMT membership proof against a signed `SmtRootAttestation`, in place of the Groth16 half. |

### Why not option (c) for anything

A succinct receipt would replace a statement that needs no zero-knowledge and
no succinctness, because every witness is already public beside it. It would
also cost what the constraints below describe: no proving on native Windows,
no browser verifier, roughly 778 KB per receipt against roughly 800 B, and a
Poseidon fold in RISC-V for every proof. A plain path costs 20 × 32 B for the
depth-20 snapshot tree, or the leaf-side siblings of a BLAKE3 SMT proof,
verifies in microseconds in Rust, JS and Python, and needs no trusted setup and
no proving at all.

### `document_existence` → plain path

- **Checkpoints and gossip.** The append transition is the checkpoint's
  existence evidence. The producer stops calling `prove_existence` and stops
  writing `groth16_proof`/`public_signals`. The sign-only branch
  (`src-tauri/src/anchoring/own_checkpoint.rs:272-292`) becomes the only branch,
  and such rows become gossipable. The federation receiver drops
  `reject_null_proof` and `verify_checkpoint_proof`
  (`src-tauri/src/federation/verify.rs:39-48`, `:502-563`), so the order becomes
  statement signature, then append transition, then equivocation.
- **Records.** The record endpoint returns the leaf, the depth-20 path and
  `snapshot_sig`. The verifier folds the path, derives the index from the path
  bits, and checks the BJJ signature over the snapshot digest. That is the
  check `verifyAnchoredExistence` already approximates in three steps today
  (`app/public-ui/src/lib/api/verification.ts:148-215`), without the pairing.

### `unified_canonicalization_inclusion_root_sign` → receipt + plain path

The composite statement "this private JSON canonicalizes to a record committed
in a signed Olympus root" becomes:

1. verify the succinct receipt under the pinned image ID, then decode the
   journal (ADR-0040 steps 1-3, unchanged);
2. require the caller's `sourceCommitment` to equal the journal's (unchanged);
3. verify a plain BLAKE3 SMT membership proof with
   `olympus_crypto::smt::verify_existence_proof_against_shard_root` against a
   `blake3_smt_root` that carries a valid `SmtRootAttestation`
   (`src-tauri/src/api/monitor/proof_blake3.rs:296-310` is the existing
   signed-root gate);
4. require the proved leaf's `value_hash` to equal the journal's
   `canonical_digest`.

Step 4 is the new binding equation. It replaces the Poseidon section-commitment
equation of ADR-0040 ("Binding the journal to Groth16"), which then has no
consumer. The implementation PR must first confirm that the ingest
`value_hash` of a JSON record is `BLAKE3(canonical_bytes)`. If it is not, the
guest journal must also commit the recipe the ingest path uses. That is a guest
change, so it produces a new image ID and requires its own compatibility
decision under ADR-0040's "Guest identity" rules. It does not reopen this ADR.

Resolution: it was not. Ingest hashed the raw upload. Rather than change the
guest, ingest now canonicalizes a declared JSON upload before committing it,
so `value_hash = BLAKE3(canonical_bytes) = canonical_digest`. The public
identifier for the composite is `canonicalization_receipt_inclusion`; the
`unified_*` identifiers answer `410`.

This statement is stronger than today's: the root is one that Olympus signs,
where today the Groth16 roots are caller-chosen.

### Required check the replacement must add

Neither the Rust nor the JS append-transition verifier binds the path's index
bits to `tree_size - 1`. `verify_append_transition` folds the path and checks
the signature (`src-tauri/src/anchoring/own_checkpoint.rs:1453-1524`).
`verifyAppendTransition` checks the sizes differ by one and folds the path
(`verifiers/javascript/verify.js:410-438`). Neither checks which position the
path addresses. Groth16 does not close this today, because the federation
verifier never binds `leafIndex` (`src-tauri/src/federation/verify.rs:524-551`).
The producer does enforce the invariant (`own_checkpoint.rs:1126-1134`).

Once the path is the only existence evidence, every verifier — Rust desktop,
`verifiers/rust`, `verifiers/javascript`, the Python client — must require
`index(path_indices) == tree_size - 1` for append transitions, and
`index == snapshot_index < snapshot_size` for record paths. That check takes
over from H-2 (see below). It is crypto-sensitive and lands as its own PR
before Groth16 is removed, so there is never a release where the path is
trusted without it.

## The five constraints

1. **RISC Zero proving does not run on native Windows.** `zkvm-prover` is
   Linux/WSL2-only (`src-tauri/Cargo.toml:45-48`). This decision adds no RISC
   Zero proving anywhere. Checkpoints, gossip, record bundles and checkpoint
   bundles need no proving at all after the change, so native Windows
   producers keep every capability they have today. The only Linux-only path
   is the existing canonicalization receipt, already `503` on native Windows
   by ADR-0040 ("Platform and operational behavior").

2. **No JS or browser verifier for succinct receipts.** No new receipt
   consumer is created. The JS verifier never ran a Groth16 pairing: it binds
   signals, then prints a `cargo run` command for the operator
   (`verifiers/javascript/verify.js:26-34`, `:614-703`). The UI does not verify
   Groth16 either; it posts to the server's `/zk/verify`
   (`app/public-ui/src/hooks/useAuditProof.ts:15-16`, `:205`). Dropping the
   `groth16` block makes `verify.js` a **complete** offline verifier, since
   checks 1-5 already cover the anchor digest, Ed25519, BJJ statement, append
   transition and SMT root attestation (`verify.js:14-25`). The canonicalization
   composite stays verifiable only in Rust (desktop and `verifiers/rust`), as
   it is today, and has no UI consumer.

3. **Receipt size and prove time.** No receipt replaces a Groth16 proof. A
   depth-20 path is 640 B of siblings plus 20 index bits, about the size of
   the ~800 B Groth16 proof it replaces. Checkpoint emission drops a Groth16
   prove from the cron path (`own_checkpoint.rs:1031-1036`), and the
   record-bundle endpoint drops its lazy prove and cache
   (`src-tauri/src/api/ingest/zk_bundle.rs:94-101`, `:172-189`). No Poseidon
   folding ever runs in RISC-V.

4. **Wire, schema and column breaks.**
   - **Federation wire.** `PEER_CHECKPOINT_WIRE_VERSION` goes from 3 to 4
     (`src-tauri/src/federation/mod.rs:60`). Version 4 removes
     `groth16_proof` and `public_signals` and makes `append_transition`
     required at the type level rather than only by the runtime check
     (`federation/verify.rs:84-88`). ADR-0046 also requires the SLH-DSA
     signature and key ID in v4. The exact-match version gate
     (`federation/verify.rs:128-134`) already rejects mixed-version peers, so
     the federation upgrades together. That is acceptable before production.
   - **Checkpoint bundle.** `olympus-checkpoint-bundle/v5` removes the
     `groth16` block (`checkpoint_bundle.rs:47`, `:125-132`, `:555-566`) and the
     "no Groth16 proof" refusal (`:178-185`). The existing
     `append_transition` carries the existence evidence. ADR-0046 adds the
     required SLH-DSA signature and key ID.
     `docs/reference/checkpoint-bundle-schema.md`, `verify.js`, `verifiers/rust` and the
     Python client move to v5 in the same PR. Verifiers stop accepting v4,
     because a v4 bundle's `groth16` block would be checked against a vkey no
     longer shipped.
   - **Record bundle.** `GET /ingest/records/hash/{hash}/zk_bundle` returns
     `410 Gone` with a pointer to a new
     `GET /ingest/records/hash/{hash}/inclusion` that returns the path. This
     follows the precedent of the retired `_sign` identifier
     (`src-tauri/src/api/zk/mod.rs:56-76`).
   - **Columns.** `own_checkpoints.groth16_proof` and `public_signals` are
     nullable (`migrations/0041_add_own_checkpoints.sql:60-61`) and simply stop
     being written. `peer_checkpoints.groth16_proof` and `public_signals` are
     `NOT NULL` (`migrations/0025_add_peer_checkpoints.sql:9-10`) and must have
     the constraint relaxed in the same migration that ships wire v4.
     `ingest_records.zk_bundle` (`migrations/0029_add_zk_snapshot_columns.sql:31`)
     stops being read or written. A later migration drops all five columns. Any
     migration that touches tables must regenerate
     `EXTERNAL_PG_SEMANTIC_INVENTORY_BLAKE3`. Pre-v1 data is dev-only, so no
     backfill is needed.
   - **`/zk/verify` and `/zk/prove`.** `document_existence`, `non_existence`
     and `unified_section_commitment_inclusion_root` return `410 Gone`. The
     canonicalization composite moves to a new identifier for the step-1-to-4
     statement above, and `unified_canonicalization_inclusion_root` returns
     `410` with a pointer to it.

5. **Off Groth16 entirely, and no Olympus use of the RISC Zero wrapper.**
   After the last PR, no Olympus path loads or calls a BN254 pairing verifier:
   the direct `ark-groth16` and `ark-circom` dependencies, the snarkjs helper
   and the vendored circomlib go. RISC Zero receipts stay succinct-only. One
   transitive link remains: `risc0-zkvm` 3.1.0 unconditionally depends on
   `risc0-groth16` 3.0.6, which brings `ark-groth16` 0.5.0 and `ark-bn254`
   0.5.0 into both dependency graphs and builds. Nothing loads or calls it;
   removing it needs an upstream feature change or a patch. ADR-0048 phase 8
   tracks that. RISC Zero ran its own
   Groth16 ceremony. Its wrapper still relies on the security of the
   classical BN254 pairing.
   [RISC Zero security model](https://dev.risczero.com/api/3.0/security-model)
   Both verifiers already reject non-succinct receipts
   (`src-tauri/src/zk/canonicalization.rs:130`, `:223`,
   `verifiers/rust/src/canonicalization.rs:128`), but both verifier contexts
   still register Groth16 verifier parameters
   (`src-tauri/src/zk/canonicalization.rs:42-48`,
   `verifiers/rust/src/canonicalization.rs:198-208`). The fixture host tool's
   `strict_verifier_context` registers them too
   (`proofs/zkvm/canonicalization/host-tools/src/main.rs:341-347`). This
   decision removes `.with_groth16_verifier_parameters(...)` from all three,
   so the wrapper's trust root is not even loaded, and adds a test that a Groth16-wrapped receipt for
   the pinned image is rejected. Baby Jubjub remains in the intermediate
   signature format. [ADR-0048](ADR-0048-post-quantum-archival-suite.md) supersedes that choice for final
   archival evidence.

## Amendment proposed by ADR-0048

[ADR-0048](ADR-0048-post-quantum-archival-suite.md) defines the end state after
this Groth16 retirement. The plain-path/BJJ descriptions above describe
the intermediate evidence format. For the first federation wire v4 and
checkpoint bundle v5 release, ADR-0046 requires the checkpoint's SLH-DSA
signature and key ID alongside the classical signatures. Verifiers require
both under pinned keys. ADR-0048 selects SHA2-256s for that archival
signature (amended from SHA2-192s on 2026-12-10). The subsequent BLAKE3
snapshot and SLH-DSA-only release uses new tree and signature domains,
federation wire v5 and checkpoint bundle v6. Native Rust checks the final snapshot path and timestamped statement
against the pinned authority. The JavaScript and Python paths use the
same suite and trust policy where they verify this evidence.

Tauri and the offline Rust verifier keep the native succinct
canonicalization receipt verifier, pinned to the guest image and the
receipt's own context. They reject every other receipt variant. The Groth16
wrapper's verifier parameters are removed from all three contexts (Constraint
5), so the wrapper's trust root is not loaded. The `risc0-groth16` crate
itself remains an unused transitive dependency of `risc0-zkvm` 3.1.0 until an
upstream feature change or patch drops it; ADR-0048 phase 8 tracks that, and
the BN254 link is not claimed gone. The canonicalization proof flow
carries these receipts. Checkpoint and record bundles carry paths and
signatures. Before enabling the new composite, confirm the real JSON
ingest recipe supplies the digest required by step 4. If the recipes
differ, pin a new guest image that binds the ingest recipe before shipping
Phase 4. Delete the Poseidon section equation and signal check with the
unified circuit only after verification checks both the authenticated shard
SMT root in step 3 and the byte equality in step 4.

The depth-20 path length, index binding and append semantics carry through
the BLAKE3 cutover. ADR-0048 defines the new leaf and node domains and the
separate timestamped statement, and requires a fresh lineage for the
pre-production hash-suite cutover.

## Sequencing

Each step is its own PR, passes alone, and follows AGENTS.md "Branches and pull
requests". Crypto-sensitive steps go separately from docs and tooling.

1. **Delete `federation_quorum`.** Remove the circuit, its manifest, the
   `quorum-circuit` feature (`src-tauri/Cargo.toml:49-58`), the gated code in
   `zk/prove.rs`, `zk/verify.rs`, `zk/witness/quorum`, `startup.rs:357-371`,
   `:584`, and `api/credentials/quorum.rs:198-300`, the CI nextest and
   mutation jobs that enable the feature (`.github/workflows/ci.yml:2278-2286`,
   `.github/workflows/mutation-testing.yml:446-494`) and the
   `docker/compose.audit.yml` feature list. Leave the
   `quorum_proof`/`quorum_proof_signals` columns for the final column-drop
   migration. Nothing reads them.
2. **Delete `non_existence`.** It is already `501` on both routes. Make it
   `410`, and remove the circuit, vkey, manifest, `prove_non_existence`, the
   witness, its entries in `startup.rs` and the UI `ZkCircuit` union.
3. **Bind the path index** in all four verifiers (see "Required check").
   Crypto PR with negative tests that mutate one index bit and assert the
   rejection reason.
4. **Retire `document_existence`.** Wire v4, bundle v5, the `inclusion`
   route, `410` for `zk_bundle`, the nullability migration, `verify.js` v5,
   the UI `useAuditProof`/`verifyAnchoredExistence` move to path verification.
   This step may be a stacked pair (federation wire, then bundles and UI) to
   stay under the size limit.
5. **Recompose canonicalization** (steps 1-4 of the unified replacement),
   after confirming the `value_hash` recipe. Retire the unified circuit and its
   `/zk/verify`/`/zk/prove` arms.
6. **Remove the Groth16 stack.** `ark-groth16`, `ark-circom`, the `prover`
   feature's Groth16 meaning, `zk/zkey.rs`, `zk/vkey.rs`, `zk/proof.rs`'s
   snarkjs parsing, `zk/manifest.rs`, `build.rs::verify_manifest_vkey_blake3`
   (`src-tauri/build.rs:98`), `verifiers/rust/src/groth16.rs` and
   `empty_root.rs`, and the RISC Zero Groth16 verifier parameters. AGENTS.md's ask-first rule
   covers new dependencies; this step only removes them.
7. **Remove ceremony material and drop the columns** (below).

## Ceremony material and tooling

When step 6 lands, these are deleted rather than archived in-tree; git history
keeps them. `proofs/keys/manifests/*.json`, the two committed vkeys,
`proofs/keys/PROVENANCE.md`, `proofs/setup_circuits.sh`,
`proofs/phase2_ceremony.sh`, `proofs/snarkjs_node_helper.js`,
`proofs/smoke_test.sh`, `proofs/circomspect.sh` and its baseline,
`proofs/formal_verify.sh`, `proofs/CEREMONY_INTEGRITY.md`,
`proofs/UNIFIED_PROOF_README.md`, `proofs/vendor/circomlib` with
`scripts/check_circomlib_upstream.sh`, `docker/Dockerfile.zk-setup`, the
`circomlib-provenance` and `formal-circuit-verify` CI jobs
(`.github/workflows/ci.yml:1279`, `:1340`), circom in the CI image, and the
`OLYMPUS_CEREMONY_*` variables, including the production-required
`OLYMPUS_CEREMONY_TRUSTED_CONTRIBUTORS_JSON`, with its `exit(2)` path in
startup. `proofs/zkvm/` stays; it holds the RISC Zero guest.

`docs/guides/quickstart.md` loses the one-time `setup_circuits.sh` step that must
precede `cargo tauri build`. That removes the main first-build obstacle on
native Windows, where the setup script does not run.

## What the AGENTS.md invariants become

- **"Ceremony manifests are atomic"** is deleted. Its successor is the
  existing ADR-0040 rule that the guest ELF and its `.id` file move together
  and a changed image ID needs an explicit compatibility decision.
- **"`prove_circom` is the only sanctioned proving entry"** is deleted with
  `prove_circom` (`src-tauri/src/zk/prove.rs:274`) and `CircomProvingKey`
  (`src-tauri/src/zk/zkey.rs:42`). No Olympus code proves anything except the
  canonicalization guest.
- **"`/zk/verify` enforces the `treeSize=0` invariant (H-2)"** becomes: every
  plain-path verifier requires `tree_size ≥ 1` and that the index derived from
  the path bits is `tree_size - 1` for append transitions, or equals the
  signed `snapshot_index < snapshot_size` for record paths. H-2 existed because
  a SNARK disabled its own bound at zero. A plain verifier has no such mode,
  but the index binding is the same class of check and must be stated as an
  invariant.
- **"Two names that mislead"** loses its second half once the unified stem is
  gone.
- The leaf-hash, SMT, canonical JSON and insert-only invariants are unchanged
  by this ADR. The quorum-domain and attestation messages keep their current
  domains in the intermediate format; ADR-0048 defines new domains for the
  final format.

## Consequences

- Olympus no longer depends on its single-contributor Groth16 setup. The
  intermediate format retains BJJ, Ed25519, and Olympus Poseidon.
  [ADR-0048](ADR-0048-post-quantum-archival-suite.md) supersedes their retention for final archival
  evidence. BLAKE3 and the RISC Zero succinct receipt carry forward.
- The JS offline verifier checks checkpoint and bundle signatures on every OS,
  with no hand-off to a Rust pairing step. The canonicalization composite keeps
  its native-Rust succinct-receipt check under ADR-0048, so that one path still
  delegates.
- No proving runs in checkpoint emission, gossip or record export, so native
  Windows producers lose nothing and the build needs no circuit artifacts.
- Hiding is given up where it was nominal. Relying parties see the leaf and
  path, which they already saw beside the proof.
- The canonicalization composite gets a stronger statement (inclusion under a
  signed root) at the cost of a new binding equation and possibly a guest
  change.
- Federation and the bundle formats take a coordinated breaking change
  for Groth16 retirement. The subsequent BLAKE3 snapshot cutover has
  separate versions under ADR-0048.
- A future need for real hiding (for example private set membership for SBT
  holders) has no proof system ready. It would need its own ADR and would start
  from a transparent system, not from Groth16.

## Alternatives considered

- **Keep Groth16 and run a real multi-party Phase-2 ceremony.** Rejected. It
  fixes the trust problem but keeps proofs whose witnesses are public beside
  them, plus the whole Circom/ceremony toolchain, for no relying-party gain.
- **Move the live circuits to RISC Zero receipts (option c).** Rejected for
  the reasons under "Why not option (c)": Windows proving, no browser verifier,
  roughly 1,000× larger artifacts, and Poseidon in RISC-V, all to prove facts
  that need neither hiding nor succinctness.
- **Wrap receipts with RISC Zero's Groth16 for compact on-chain-style
  verification.** The wrapper's classical BN254 pairing assumption fails the
  archival post-quantum requirement.
- **A transparent SNARK such as PLONK with KZG, or Halo2 with IPA.** KZG still
  needs a universal setup. IPA does not, but it is another circuit stack to
  audit. Neither is needed when the statements have nothing to hide.
- **Keep `document_existence` only for records, as an optional privacy mode
  that omits the leaf.** Rejected. The record bundle already ships the leaf
  (`zk_bundle.rs:160-170`) and the snapshot signature commits to it, so the
  mode does not exist today and inventing it would need a new signature scheme
  as well as the circuit.

## Open questions for the implementation PRs

- ~~Confirm the ingest `value_hash` recipe for JSON records (step 5).~~
  Resolved 2026-12-09: it was `BLAKE3(raw_bytes)`. The owner chose to
  canonicalize declared JSON before ingest instead of changing the guest, so
  `value_hash = canonical_digest` and the guest and image ID are unchanged.
  See ADR-0040 "Amendment: ledger binding under ADR-0045".
- The guest is moving to RISC Zero 3.1.0 on `chore/risc0-guest-3.1` (image
  ID `c39a8c6b…6f30`), which supersedes ADR-0040's "guest stays on 3.0.5".
  If step 5 changes the guest, fold both into one image-ID change rather than
  two.
- Decide whether the record `inclusion` route returns the BLAKE3 SMT proof
  as well as the Poseidon snapshot path, so a relying party can tie a record to
  the ADR-0044 root without a second call.
