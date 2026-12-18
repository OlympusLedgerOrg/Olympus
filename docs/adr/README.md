# Architecture Decision Records

Index of all ADRs in this directory. Numbering has gaps (some numbers were
reserved by design discussions that never produced a committed record), and
file naming switched from `NNNN-` to `ADR-NNNN-` at ADR-0009 — both prefixes
are valid history; new ADRs use the `ADR-NNNN-` form.

| ADR                                                                    | Title                                                                              | Status                                                       |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| [ADR-0001](0001-incremental-tree-reconstruction.md)                    | Incremental / paginated tree reconstruction                                        | Superseded                                                   |
| [ADR-0002](0002-mutation-testing-and-differential-fuzzing.md)          | Mutation testing + cross-implementation differential fuzzing                       | Superseded                                                   |
| [ADR-0003](0003-parser-version-leaf-domain-separator.md)               | Parser-version binding in the leaf hash domain separator                           | Accepted                                                     |
| [ADR-0004](0004-model-hash-leaf-domain-separator.md)                   | Model-hash binding in the leaf hash domain separator                               | Accepted                                                     |
| [ADR-0005](0005-structured-leaf-prefix-shard-binding.md)               | Structured leaf prefix + shard-ID binding                                          | Accepted                                                     |
| [ADR-0009](ADR-0009-poseidon-hash-suite.md)                            | Poseidon hash suite contract (poseidon-bn254-v1)                                   | Superseded by ADR-0045/ADR-0048 (Poseidon retired; historical body below unchanged) |
| [ADR-0021](ADR-0021-smt-with-ct-operational-hardening.md)              | CD-HS-ST with CT-style operational hardening                                       | Accepted; implemented (2026-08-13)                           |
| [ADR-0022](ADR-0022-smt-lazy-deep-node-storage.md)                     | Lazy deep-node storage for the persistent SMT                                      | Accepted, implemented                                        |
| [ADR-0023](ADR-0023-rasterized-tile-redaction.md)                      | In-house rasterized tile redaction                                                 | **Rejected** (2026-06-07)                                    |
| [ADR-0024](ADR-0024-zk-tile-redaction.md)                              | Hybrid rasterized ZK tile redaction                                                | **Rejected** (2026-06-08)                                    |
| [ADR-0025](ADR-0025-pdf-object-level-redaction.md)                     | PDF object-level redaction commitment                                              | Accepted; amended by ADR-0026 and ADR-0030                   |
| [ADR-0026](ADR-0026-multiformat-object-redaction-producer.md)          | Multi-format object-level redaction producer                                       | Accepted; implemented                                        |
| [ADR-0027](ADR-0027-dataset-manifest-commitments.md)                   | Dataset-manifest commitments + client CLI/SDK                                      | Accepted, implemented (2026-06-12)                           |
| [ADR-0028](ADR-0028-modern-pdf-xref-stream-redaction.md)               | Modern-PDF xref-stream + object-stream redaction                                   | Accepted; implemented                                        |
| [ADR-0029](ADR-0029-visual-text-region-redaction.md)                   | End-user visual redaction: object labels + text-run redaction                      | Proposed; Phase A1 implemented                               |
| [ADR-0030](ADR-0030-redaction-signed-merkle-drop-groth16.md)           | Redaction via signed Merkle fold; drop redaction Groth16                           | Accepted, implemented (2026-06-15); superseded in part by ADR-0048 (V5 SLH-DSA/BLAKE3; V3 not live) |
| [ADR-0031](ADR-0031-transition-attestations-insert-only-ledger.md)     | Transition attestations + enforced insert-only ledger                              | Accepted, implemented (2026-06-16); §4 decided 2026-12-03 (Option 1) |
| [ADR-0032](ADR-0032-retire-witness-over-root-cosignature.md)           | Retire the witness-over-root cosignature scaffold                                  | Accepted (2026-06-16)                                        |
| [ADR-0033](ADR-0033-checkpoint-quorum-cosignatures.md)                 | Checkpoint-quorum co-signatures (OLY:CHECKPOINT:QUORUM:V2)                         | Accepted; implemented (2026-08-13)                           |
| [ADR-0034](ADR-0034-fixed-width-redaction-tokens.md)                   | Standardized fixed-width redaction tokens + format-specific sanitization           | Accepted, implemented (2026-06-24)                           |
| [ADR-0035](ADR-0035-crypto-agility-signature-envelopes.md)             | Crypto-agility signature envelopes                                                 | Accepted; scaffold implemented                               |
| [ADR-0036](ADR-0036-network-security-and-request-envelopes.md)         | Network security and signed request envelopes                                      | Accepted; extractor + opt-in admin mutation gate implemented |
| [ADR-0037](ADR-0037-object-redaction-selection-staging-commit-flow.md) | Object-based redaction selection, staging, and commit flow                         | Accepted; implemented (2026-08-12)                           |
| [ADR-0038](ADR-0038-experimental-post-quantum-hybrid-envelopes.md)     | Experimental post-quantum hybrid envelopes                                         | Proposed; experimental only                                  |
| [ADR-0039](ADR-0039-transactional-database-agnostic-smt-storage.md)    | Transactional database-agnostic SMT storage                                        | Accepted (2026-07-13)                                        |
| [ADR-0040](ADR-0040-risc-zero-canonicalization-receipts.md)            | RISC Zero canonicalization receipts composed with Groth16 inclusion                | Accepted; amended by ADR-0045                                |
| [ADR-0041](ADR-0041-role-separated-trust-list-rotation.md)             | Role-separated trust-list rotation, quorum enforcement, and signer activation      | Proposed (2026-07-21)                                        |
| [ADR-0042](ADR-0042-realm-identity-authority-epochs.md)                | Realm identity and authority epochs                                                | Proposed (2026-07-21; revised 2026-07-23)                    |
| [ADR-0043](ADR-0043-local-secret-storage-and-recovery.md)              | Local secret storage and recovery — OS-keychain-first with encrypted-blob fallback | Proposed (2026-08-11; research/design only)                  |
| [ADR-0044](ADR-0044-smt-root-attestation.md)                           | BLAKE3 CD-HS-ST SMT root attestation                                               | Accepted, implemented (2026-08-13)                           |
| [ADR-0045](ADR-0045-leave-groth16.md)                                  | Leave Groth16: signed plain Merkle paths replace every Circom circuit              | Accepted (2026-12-06)                                        |
| [ADR-0046](ADR-0046-slh-dsa-replaces-ml-dsa.md)                        | SLH-DSA replaces ML-DSA, and signs every checkpoint                                | Accepted (2026-12-06)                                        |
| [ADR-0047](ADR-0047-post-quantum-requirements-per-artifact-class.md)   | Post-quantum requirements per artifact class                                       | Accepted (2026-12-06). Decision document only — no code, no dependency, no migration, no wire-format change |
| [ADR-0048](ADR-0048-post-quantum-archival-suite.md)                    | Post-quantum archival suite                                                        | Accepted (2026-12-06); implementation gated on readiness items |
| [ADR-0049](ADR-0049-snapshot-consistency-proofs.md) | Snapshot-tree consistency proofs (frontier+suffix cover, OLY:SNAP:CONSISTENCY:V1) | Accepted (2026-12-12; wire v6 + bundle v7 formats frozen) |
| [ADR-0050](ADR-0050-snapshot-tree-depth-32.md) | Snapshot tree depth 32 (2^32 records per shard) | Proposed (2026-12-12) |
| [ADR-0051](ADR-0051-checkpoint-quorum-witness-layer.md) | Checkpoint quorum as a witness layer on anchored acceptance | Accepted (2026-12-13); implemented (PR-1…PR-5) |
| [ADR-0052](ADR-0052-revocation-epochs.md) | Issuer-signed monotonic revocation epochs over an SMT set root | Proposed (2026-12-17); implemented: core format, producer, server judgment, JS/Python mirrors, archive-entry verifiers (publication blocked on archive provisioning) |

When adding an ADR: pick the next unused number, use the `ADR-NNNN-slug.md`
naming form, include a Status line near the top, and add a row here in the
same commit.
