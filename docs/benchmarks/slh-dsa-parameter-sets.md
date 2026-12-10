# SLH-DSA parameter sets: measured size and time

Measured 2026-12-10 to settle ADR-0048's parameter set before v1. This is the
measurement ADR-0046 ("Signing cost") and ADR-0048 ("Require measurements of
signing, verification, and encoded message size at actual artifact volumes
before first emission") asked for. The result is recorded in the
[ADR-0048 amendment](../adr/ADR-0048-post-quantum-archival-suite.md#amendment-2026-12-10-slh-dsa-sha2-256s).

## Method

A throwaway Rust program (not committed: it needs `flate2`, which is not an
approved dependency) used RustCrypto `slh-dsa =0.2.0`, the version
`olympus-crypto` pins, with the production call shape: hedged signing of a
32-byte message under the `OLY:CHECKPOINT:PQ:V1` FIPS 205 context. Release
build, Rust 1.95, one 4-core Intel Xeon at 2.10 GHz (cloud container).
Timings are medians of 5 signs and 50 verifies; they vary by machine and are
here to compare the two sets, not as a performance guarantee.

Artifacts were built with every field at realistic width: decimal BN254
field elements of 76 digits, the 20-entry append path, the long
`message_doc` strings, and real signatures hex-encoded as the wire does
(`CheckpointPqWire.signature_hex`). Sizes are compact JSON, as Axum's `Json`
emits, and the same bytes after gzip at the default level.

## Results

| | SHA2-192s | SHA2-256s | 256s − 192s |
| --- | ---: | ---: | ---: |
| Public key | 48 B | 64 B | +16 B |
| Signature, raw | 16,224 B | 29,792 B | +13,568 B |
| Signature, hex on the wire | 32,448 chars | 59,584 chars | +27,136 B |
| Sign (median) | 429 ms | 412 ms | about equal |
| Verify (median) | 0.38 ms | 0.55 ms | +0.17 ms |

Signing time is the same for both sets in this implementation, so the cost of
256s is size and a fraction of a millisecond per verification, not signing.

### Bundles and credentials

| Artifact | PQ signatures | 192s JSON / gzip | 256s JSON / gzip |
| --- | ---: | ---: | ---: |
| Checkpoint bundle v5 without the PQ leg (baseline) | 0 | 5.2 KB / 2.8 KB | 5.2 KB / 2.8 KB |
| Checkpoint bundle v5 | 1 | 37.8 KB / 22.4 KB | 64.9 KB / 38.2 KB |
| Record bundle under ADR-0048 (re-carries the checkpoint signature) | 1 | about the same as the checkpoint bundle | about the same as the checkpoint bundle |
| Credential today (BJJ only) | 0 | 1.0 KB / 0.6 KB | 1.0 KB / 0.6 KB |
| Credential, one issuer signature | 1 | 33.6 KB / 19.9 KB | 60.7 KB / 35.7 KB |
| Credential, 2-of-3 quorum | 2 | 66.1 KB / 38.7 KB | 120.4 KB / 69.9 KB |
| Credential, 3-of-5 quorum | 3 | 98.7 KB / 57.4 KB | 180.1 KB / 104.0 KB |

A checkpoint or record bundle carries exactly **one** PQ signature: ADR-0046
§3 signs the checkpoint statement and both attestations together, and a record
bundle re-carries that one signature instead of minting its own. A credential
carries one issuer signature, or one approval per approving roster member
under ADR-0048's quorum rule. Signatures are 86% to 98% of the bytes of every
artifact above that carries one, and each one costs 27 KB of JSON (about 16 KB gzipped) more at
256s.

### Storage and gossip

The checkpoint cron (`OLYMPUS_ANCHOR_INTERVAL_SECS`, default 300) emits a new
signed row only when the shard's tree has grown, so a shard emits at most 288
checkpoints a day. At that ceiling, every node that stores the row (its
producer and each federation peer) holds 7.8 MB a day more per shard at 256s
in today's hex JSONB encoding, or about 2.9 GB a year; storing the signature
as raw bytes would halve both numbers. A shard that ingests during office
hours only, or in batches, emits far fewer rows.

## Reproducing

Sign a 32-byte message with `SigningKey::<Sha2_256s>` and
`SigningKey::<Sha2_192s>` via `try_sign_with_context(msg, b"OLY:CHECKPOINT:PQ:V1", Some(&randomizer))`,
then build the v5 bundle from `docs/checkpoint-bundle-schema.md` with those
signatures hex-encoded in `pq_signature.signature_hex`. The fixed signature
lengths come from FIPS 205 Table 2, so only the per-artifact baseline (the
non-signature fields) depends on the sample values.
