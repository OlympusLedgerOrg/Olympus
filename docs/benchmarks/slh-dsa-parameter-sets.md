# SLH-DSA parameter sets: measured size and time

Measured 2026-12-10 to settle ADR-0048's parameter set before v1. This is the
measurement ADR-0046 ("Signing cost") and ADR-0048 ("Require measurements of
signing, verification, and encoded message size at actual artifact volumes
before first emission") asked for. The result is recorded in the
[ADR-0048 amendment](../adr/ADR-0048-post-quantum-archival-suite.md#amendment-2026-12-10-slh-dsa-sha2-256s).

## Method

A standalone Rust program (its source is under [Reproducing](#reproducing);
it is not a workspace member because it needs `flate2`, which Olympus does not
depend on) used RustCrypto `slh-dsa =0.2.0`, the version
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
| Checkpoint bundle v5 | 1 | 37.8 KB / 22.4 KB (hypothetical) | 64.9 KB / 38.2 KB |
| Record bundle under ADR-0048 (re-carries the checkpoint signature) | 1 | about the same as the checkpoint bundle | about the same as the checkpoint bundle |
| Credential today (BJJ only) | 0 | 1.0 KB / 0.6 KB | 1.0 KB / 0.6 KB |
| Credential, one issuer signature | 1 | 33.6 KB / 19.9 KB | 60.7 KB / 35.7 KB |
| Credential, 2-of-3 quorum | 2 | 66.1 KB / 38.7 KB | 120.4 KB / 69.9 KB |
| Credential, 3-of-5 quorum | 3 | 98.7 KB / 57.4 KB | 180.1 KB / 104.0 KB |

The 192s checkpoint bundle is a size comparison only: v5 pins the 256s
suite, and its verifiers require `pq_signature.signature_hex` to be exactly
59,584 hex characters, so a bundle carrying a 32,448-character 192s
signature fails the v5 length check. The credential rows are hypothetical
for both sets, since credentials carry no PQ signature yet (ADR-0048 step 3).

A checkpoint or record bundle carries exactly **one** PQ signature: ADR-0046
§3 signs the checkpoint statement and both attestations together, and a record
bundle re-carries that one signature instead of minting its own. A credential
carries one issuer signature, or one approval per approving roster member
under ADR-0048's quorum rule. Signatures are 86% to 98% of the bytes of every
artifact above that carries one, and each one costs 27 KB of JSON (about 16 KB gzipped) more at
256s.

### Storage and gossip

The checkpoint cron emits a new signed row only when the shard's tree has
grown, at most once per `OLYMPUS_ANCHOR_INTERVAL_SECS`. That interval
defaults to 3600 s (`src-tauri/src/anchoring/mod.rs`), `.env.example` sets
300 s, and `cron::spawn` floors it at 60 s. Every node that stores the row
(its producer and each federation peer) holds 27,136 bytes more per row at
256s in today's hex JSONB encoding:

| Interval | Rows per shard per day, at most | Extra per day | Extra per year |
| --- | ---: | ---: | ---: |
| 3600 s (default) | 24 | 0.65 MB | 0.24 GB |
| 300 s (`.env.example`) | 288 | 7.8 MB | 2.9 GB |
| 60 s (floor) | 1,440 | 39 MB | 14 GB |

Storing the signature as raw bytes would halve every figure. A shard that
ingests during office hours only, or in batches, emits far fewer rows.

## Reproducing

The program below is the one that produced these numbers. Put it in a
scratch crate outside this repository (it needs `flate2`, which Olympus does
not depend on) and run `cargo run --release`.

- **Sample values.** Every decimal field element is a `1` followed by 75
  random digits, and every hex field is random bytes of the schema's width,
  so the JSON byte counts are fixed by the template and reproduce exactly.
  Gzip sizes move by a few bytes between runs because the content is random.
- **Compression.** `flate2`'s default level, the same as `gzip -6`.
- **Timing.** Five hedged signs under the `OLY:CHECKPOINT:PQ:V1` context,
  reporting the median, then fifty verifies of the last signature, reporting
  the median.

<details>
<summary><code>Cargo.toml</code> and <code>src/main.rs</code></summary>

```toml
[package]
name = "pqm"
version = "0.1.0"
edition = "2021"
[dependencies]
slh-dsa = "=0.2.0"
serde_json = "1"
flate2 = "1"
hex = "0.4"
rand = "0.8"

[profile.release]
opt-level = 3
```

```rust
use flate2::{write::GzEncoder, Compression};
use rand::RngCore;
use serde_json::{json, Value};
use slh_dsa::{ParameterSet, Sha2_192s, Sha2_256s, SigningKey, VerifyingKey, Signature};
use std::io::Write;
use std::time::Instant;

fn rhex(n: usize) -> String { let mut b = vec![0u8; n]; rand::thread_rng().fill_bytes(&mut b); hex::encode(b) }
fn rdec() -> String { // ~77-digit decimal below BN254 r
    let mut s = String::from("1"); let mut r = rand::thread_rng();
    for _ in 0..75 { s.push(char::from(b'0' + (r.next_u32() % 10) as u8)); } s }
fn gz(s: &str) -> usize { let mut e = GzEncoder::new(Vec::new(), Compression::default()); e.write_all(s.as_bytes()).unwrap(); e.finish().unwrap().len() }

struct Pq { name: &'static str, pk: usize, sig_hex: String, sign_ms: f64, verify_ms: f64 }

fn run<P: ParameterSet>(name: &'static str, n: usize) -> Pq {
    let mut rng = rand::thread_rng();
    let mut seed = [0u8; 3*64];
    rng.fill_bytes(&mut seed);
    let sk = SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[64..64+n], &seed[128..128+n]);
    let vk: VerifyingKey<P> = AsRef::<VerifyingKey<P>>::as_ref(&sk).clone();
    let msg = [7u8; 32]; let ctx = b"OLY:CHECKPOINT:PQ:V1";
    let mut times = vec![]; let mut sig: Option<Signature<P>> = None;
    for _ in 0..5 { let mut rnd = vec![0u8; n]; rng.fill_bytes(&mut rnd);
        let t = Instant::now(); let s = sk.try_sign_with_context(&msg, ctx, Some(&rnd)).unwrap(); times.push(t.elapsed().as_secs_f64()*1e3); sig = Some(s); }
    let sig = sig.unwrap();
    let mut vt = vec![];
    for _ in 0..50 { let t = Instant::now(); vk.try_verify_with_context(&msg, ctx, &sig).unwrap(); vt.push(t.elapsed().as_secs_f64()*1e3); }
    times.sort_by(|a,b| a.partial_cmp(b).unwrap()); vt.sort_by(|a,b| a.partial_cmp(b).unwrap());
    let bytes = sig.to_bytes(); let pkb = vk.to_bytes();
    Pq { name, pk: pkb.len(), sig_hex: hex::encode(&bytes[..]), sign_ms: times[2], verify_ms: vt[25] }
}

fn bjj() -> Value { json!({"r8x": rdec(), "r8y": rdec(), "s": rdec()}) }

fn checkpoint_bundle(pq: Option<&Pq>) -> Value {
    let mut v = json!({
      "schema": "olympus-checkpoint-bundle/v5",
      "checkpoint": {"id": "6f1c2b7e-3d4a-4f8b-9c2e-1a2b3c4d5e6f", "format_version": "2", "checkpoint_scope": "shard",
        "shard_id": "files", "ledger_root": rdec(), "tree_size": "48213", "checkpoint_timestamp": "1796000000", "authority_pubkey_hash": rdec()},
      "bjj_eddsa_poseidon": {"scheme": "BabyJubJub-EdDSA-Poseidon", "pubkey": {"x": rdec(), "y": rdec()}, "signature": bjj(), "message": rdec(),
        "message_doc": "BJJ-EdDSA signs Fr_le(BLAKE3(OLY:CHECKPOINT:STATEMENT:V2 || version_u8 || lp(scope) || lp(shard_id) || lp(ledger_root_dec) || tree_size_i64be || checkpoint_timestamp_i64be || lp(authority_pubkey_hash_dec)))."},
      "append_transition": {"scheme": "Poseidon-one-leaf-append + BabyJubJub-EdDSA", "previous_root_hex": rhex(32), "current_root": rdec(),
        "previous_tree_size": "48212", "current_tree_size": "48213", "appended_leaf_hex": rhex(32),
        "path": {"path_elements": (0..20).map(|_| rhex(32)).collect::<Vec<_>>(), "path_indices": (0..20).map(|i| (i%2)).collect::<Vec<_>>()},
        "signature": bjj(), "message": rdec(), "message_doc": "Fold zero and appended_leaf over path to reconstruct the signed previous/current roots."},
      "smt_root_attestation": {"scheme": "BLAKE3-CD-HS-ST-root + BabyJubJub-EdDSA", "blake3_smt_root_hex": rhex(32), "signature": bjj(), "message": rdec(),
        "message_doc": "BJJ-EdDSA signs reduce_mod_l(BLAKE3(OLY:SMT:ROOT:V1 || lp(shard_id) || lp(ledger_root_be32) || lp(tree_size_u64be) || lp(blake3_smt_root_be32))). Independently ties the shard's BLAKE3 CD-HS-ST SMT subtree root to this checkpoint's (ledger_root, tree_size)."},
      "ed25519": {"scheme": "Ed25519 (RFC 8032)", "pubkey_hex": rhex(32), "signature_hex": rhex(64), "message_hex": rhex(32),
        "message_doc": "Ed25519 signs `anchor_hash`. Verify with any RFC 8032 implementation: ed25519_verify(pubkey, signature, anchor_hash)."},
      "anchor_hash": {"algorithm": "BLAKE3", "domain": "OLY:CHECKPOINT_ANCHOR:V2", "value_hex": rhex(32),
        "recompute_doc": "BLAKE3(OLY:CHECKPOINT_ANCHOR:V2 || version_u8 || lp(scope) || lp(shard_id) || lp(ledger_root_dec) || tree_size_i64be || checkpoint_timestamp_i64be || lp(authority_pubkey_hash_dec) || lp(sig_r8x_dec) || lp(sig_r8y_dec) || lp(sig_s_dec))."}
    });
    if let Some(p) = pq { v["pq_signature"] = json!({"key_id_hex": rhex(32), "signature_hex": p.sig_hex}); }
    v
}

fn credential(pq: Option<&Pq>, approvals: usize) -> Value {
    let mut v = json!({"id": "3b9f0d2c-8e71-4a5b-a6c3-9d8e7f6a5b4c", "holder_key": rhex(32), "credential_type": "records_clerk",
      "issued_at": "2026-12-10T03:44:38Z", "revoked_at": null, "issuer": "Example County Records Office", "commit_id": rdec(),
      "details": {"name": "Jane Q. Clerk", "office": "Example County Recorder", "role": "deputy_clerk", "jurisdiction": "US-XX-Example", "valid_until": "2027-12-31"},
      "issuer_pubkey": {"r8x": rdec(), "r8y": rdec(), "s": ""}, "issued_signature": bjj(), "revoked_signature": null});
    if let Some(p) = pq {
        if approvals == 0 { v["pq_issuer_signature"] = json!({"key_id_hex": rhex(32), "signature_hex": p.sig_hex}); }
        else { v["pq_approvals"] = Value::Array((0..approvals).map(|_| json!({"key_id_hex": rhex(32), "signature_hex": p.sig_hex})).collect()); }
    }
    v
}

fn row(label: &str, v: &Value) -> (usize, usize) { let s = serde_json::to_string(v).unwrap(); let r = (s.len(), gz(&s)); println!("{label:<52} {:>9} B json {:>9} B gzip", r.0, r.1); r }

fn main() {
    let a = run::<Sha2_256s>("SLH-DSA-SHA2-256s", 32);
    let b = run::<Sha2_192s>("SLH-DSA-SHA2-192s", 24);
    for p in [&a, &b] { println!("{}: pk {} B, sig {} B raw / {} hex chars, sign median {:.0} ms, verify median {:.2} ms", p.name, p.pk, p.sig_hex.len()/2, p.sig_hex.len(), p.sign_ms, p.verify_ms); }
    println!();
    row("checkpoint bundle v5, no PQ leg (baseline)", &checkpoint_bundle(None));
    let x = row("checkpoint bundle v5 @256s", &checkpoint_bundle(Some(&a)));
    let y = row("checkpoint bundle v5 @192s", &checkpoint_bundle(Some(&b)));
    println!("  delta 256s-192s: {} B json, {} B gzip", x.0-y.0, x.1-y.1);
    row("credential today (BJJ only)", &credential(None, 0));
    for (lbl, n) in [("issuer-backed (1 sig)", 0usize), ("2-of-3 quorum (2 approvals)", 2), ("3-of-5 quorum (3 approvals)", 3)] {
        let x = row(&format!("credential {lbl} @256s"), &credential(Some(&a), n));
        let y = row(&format!("credential {lbl} @192s"), &credential(Some(&b), n));
        println!("  delta: {} B json, {} B gzip", x.0-y.0, x.1-y.1);
    }
}
```

</details>
