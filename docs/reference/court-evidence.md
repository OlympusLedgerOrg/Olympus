# Olympus Evidence Pack — Information for Court Proceedings

_Audience: lawyers, opposing counsel's expert witness, judges hearing
Daubert / Frye challenges, and journalists who need to cite a primary
technical reference._

This document explains, in plain language, **what an Olympus
verification bundle proves**, **why the cryptography is admissible**,
and **how to independently verify the proofs without trusting any
Olympus operator**. It is written so that a competent third-party
technologist can reproduce every check on their own equipment.

---

## 0. v0.10 court-readiness statement — read this first

Olympus v0.10 no longer depends on a trusted setup. ADR-0045 retired
Groth16: record existence is the signed snapshot path itself, and
canonicalization is a RISC Zero succinct receipt (STARK-based, no
ceremony) composed with a membership proof under a signed BLAKE3 SMT
root. No proof in an evidence bundle is a Groth16 proof, so the Phase 2
ceremony this section used to name as the remaining hard gate no longer
applies. The red-team fixes formerly tracked as OTS-1, OTS-2, GRV-1,
and CKPT-1 are implemented in the current tree:

- OTS upgrade re-verifies the upgraded blob against the original
  anchored hash before marking a receipt upgraded.
- Calendar and TSA responses are capped at 10 MiB.
- GRV-1 capped `nPublic` and public-signal length in the standalone
  Groth16 verifier; that verifier is deleted (ADR-0045 step 6), so the
  fix is moot rather than outstanding.
- Checkpoints are explicitly shard-scoped. Since ADR-0048 step 4 they are
  format 3: one SLH-DSA-SHA2-256s signature over the shard's BLAKE3
  snapshot root, its append transition and its SMT root.

This does not by itself make every deployment court-ready: §7 lists
what Olympus does not prove, and each claim in §2 still has to be
verified independently as §3 describes. §5 records why the trusted
setup was retired rather than run.

Sections 1–9 describe the current v0.10 behavior. References to
merged red-team work cite the implementing source file or migration.

---

## 1. The single sentence

> "On date `T`, an Olympus node produced shard `S`'s Merkle root `R`
> covering tree size `N`, signed the complete scoped statement with key `K`, and registered the existence
> of that signed state with up to two independent kinds of third-party service
> (`RFC 3161`, `OpenTimestamps`)."

"Up to two" because each anchor backend is independently
opt-in via env vars (see §1.1). A third backend, Sigstore Rekor, is
**disabled**: current builds create no Rekor receipts, although a node may still
hold some from an older build. A node with neither backend
configured runs in **producer-only mode**: it still writes a
locally-signed `own_checkpoints` row each cron tick but issues no
external anchor receipts. That row is not court evidence by itself —
the court-evidence claim requires at least one external anchor to fire.

Everything below is a structured way of demonstrating the single
sentence and showing how each link in the chain resists tampering.

---

### 1.1 What the v0.10 binary actually enforces online

Anchoring infrastructure lands in stages. This callout pins which
checks the **running node** enforces in v0.10 versus which rely on
**offline tools** (`openssl ts -verify`, `ots verify`, and `rekor-cli`
for older Rekor receipts).
If you are presenting a bundle in court, both layers matter — online
enforcement makes the receipt fresh and non-replayable; offline tools
re-verify the cryptography on the opposing party's own hardware.

> **Anchoring is conditional on operator configuration.** Each
> backend fires only when its env var is set:
>
> | Backend        | Enable via                                                                                                                     |
> | -------------- | ------------------------------------------------------------------------------------------------------------------------------ |
> | RFC 3161       | `OLYMPUS_ANCHOR_RFC3161_URL`                                                                                                   |
> | OpenTimestamps | `OLYMPUS_ANCHOR_OTS_CALENDARS`; marking receipts verified also needs a Bitcoin Core header export in `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS` |
>
> `OLYMPUS_ANCHOR_REKOR_URL` does **not** enable anything. Rekor submission is
> disabled because no dedicated Rekor signing key exists, so the node logs a
> warning and ignores the URL.
>
> If none are set, the anchor cron logs `anchor cron: no
OLYMPUS_ANCHOR_* URLs configured; starting producer-only mode` and
> the `anchor_receipts` table stays empty. Confirm against your
> operator's deployment config before relying on the §3 receipts.

> **Version scope — read first.** The in-node checks in the left column
> land with PRs **#1058**, **#1061**, **#1160**, and **#1165** (the
> `own_checkpoints` unification that made the anchor cron actually run
> for the first time). A binary built _before_ those merge performs
> **none** of the online checks: it submits each receipt and stores it
> verbatim — no nonce-echo comparison, no Rekor SET verification, no OTS
> upgrade cron — and on a pre-#1165 build the anchor cron is silently
> inert because it was reading a never-written BLAKE3 column. The
> `metadata.nonce_echo_verified`, `metadata.set_verified`, and
> `metadata.phase` fields referenced below will be **absent** from real
> rows on such a build, and `anchor_receipts` itself will be empty. On
> such a build the entire evidentiary weight rests on the **offline**
> tools in the right column. Confirm your node includes all four of
> #1058, #1061, #1160, and #1165 before relying on the online column or
> the `metadata.*` checklist at the end of this section.

| Anchor             | Online (in-node) check                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Offline tool — required for full proof                                                                                                                                                                 |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **RFC 3161 TSA**   | Submission, strict message-imprint + nonce checks, CMS signature and ESS signer-certificate verification, and X.509 chain validation with the timestamp-signing certificate purpose at token `genTime`. Every platform requires operator-reviewed PEM/DER roots listed in `OLYMPUS_ANCHOR_RFC3161_TRUST_ROOTS` and uses no system or current-user root store, and SHA-1 content signatures are refused. Before this rule (Unix builds up to v0.10.0), Unix also trusted the system root store and accepted SHA-1 and tokens without the ESS binding, and such receipts carry the same `metadata` flags; verify any receipt not stored by a current build independently with `openssl ts -verify` against the TSA's reviewed root before relying on it. Invalid receipts are not stored.                                                                                                                                                                                                                                                                                                                                                                                                                                       | `openssl ts -verify` against the TSA cert chain remains the independent expert-witness cross-check on a separate verification host; the Windows application verifier itself has no OpenSSL dependency. |
| **Sigstore Rekor** | **Disabled: no new receipts.** For receipts from older builds, the checks made at submission were: response shape parse, **signedEntryTimestamp ECDSA-P-256 verification** (audit M-A2 — refuses unsigned-by-log receipts). The log key is resolved from the vendored Sigstore trust root (`vendor/sigstore/trusted_root.json`) by the entry's own `logID`, checked against that key's validity window at the entry's `integratedTime`; `OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` overrode it for a private Rekor. If neither resolved, production refused to store the receipt and dev stored it with `metadata.set_verified=false` plus a warning. Receipt responses were capped at 10 MiB and error diagnostics at 8 KiB.                                                                                                                                                                                                                       | `rekor-cli get --uuid <UUID>` to confirm the entry is still in the log + verifiable inclusion proof                                                                                                    |
| **OpenTimestamps** | Submission (pending receipt) + **periodic upgrade cron** (first run a minute after startup, then every 30 minutes by default; each run works every receipt that is due, in batches of 50, up to 1,000 per step). Durable leases deduplicate submissions by kind/hash/target, and each receipt waits out its own backoff (5 minutes, doubling to 6 hours) instead of the same oldest rows being retried. The cron parses and merges the exact commitment-rooted receipt tree and inserts an immutable `phase=upgraded` successor that embeds the Bitcoin attestation, with `verified_at` still NULL; this step needs no header manifest. A second step looks up the terminal height in the operator-pinned mainnet header manifest. It recomputes the 80-byte header hash, enforces the mainnet proof-of-work target bound, verifies the header's own proof of work, and requires the OTS terminal message to equal the header's raw Merkle-root field. Only then does it insert a further immutable successor with `bitcoin_attestation_verified=true` and a non-NULL `verified_at`; absent, stale, malformed, or mismatching header data leaves the receipt upgraded but unverified. Receipt responses are capped at 10 MiB and error diagnostics at 8 KiB. | `ots verify <receipt>` against an independently maintained Bitcoin Core node remains the recommended independent reproduction.                                                                         |

The trusted-header manifest is bounded to 16 MiB, reloaded on each upgrade tick,
and has this strict schema:

```json
{
  "schema_version": 1,
  "network": "bitcoin-mainnet",
  "headers": [
    {
      "height": 840000,
      "header_hex": "<160 lowercase hex characters from getblockheader ... false>",
      "block_hash_hex": "<64 lowercase display-order block hash>"
    }
  ]
}
```

Export each entry from an operator-controlled, fully validating Bitcoin Core
node after the required confirmation depth. Entries must be strictly increasing
by height. [`scripts/export_bitcoin_headers.py`](../../scripts/export_bitcoin_headers.py)
writes the file this way. Atomically replace the manifest when new OTS heights
become available; Olympus reloads and revalidates it before each verification
run. A manifest that is missing or invalid at startup is ignored until restart.
The optional Chainstack + Blockstream mode is a hosted observation, not a
substitute for independently validated Bitcoin Core evidence in this checklist.
A non-NULL verified_at does not by itself establish the source of the header.

**Operator checklist before relying on the bundle in court:**

- [ ] `OLYMPUS_ANCHOR_RFC3161_URL` or `OLYMPUS_ANCHOR_OTS_CALENDARS` is set. (Without either, the bundle is producer-only — no court evidence. `OLYMPUS_ANCHOR_REKOR_URL` does not count: it is ignored.)
- [ ] Any Rekor rows (older builds only) show `metadata.set_verified=true`. For the public-good log the key came from the vendored Sigstore trust root. `OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` was required only for a private Rekor instance, which by definition is not in that root.
- [ ] `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS` points to a current manifest exported from an independently controlled, fully validating Bitcoin Core node. A calendar URL without this manifest can create pending and upgraded receipts but cannot create verified successors.
- [ ] At least one anchor cron tick has elapsed since each receipt was submitted (otherwise the OTS row may still be pending).
- [ ] RFC 3161 rows show `metadata.nonce_echo_verified=true`, `metadata.cms_signature_verified=true`, and `metadata.certificate_chain_verified=true`. For OTS, require `metadata.phase='upgraded'`, `metadata.bitcoin_attestation_verified=true`, `metadata.bitcoin_header_pow_verified=true`, `metadata.bitcoin_header_merkle_root_verified=true`, and a non-NULL `verified_at`.
- [ ] Each row in `anchor_receipts` has a non-NULL `checkpoint_id` joining back to an `own_checkpoints` row (PR #1165 closure). A NULL `checkpoint_id` is a pre-#1165 row whose audit trail cannot be reconstructed from the bundle alone.
- [ ] For OTS rows: run `ots verify <upgraded_receipt> -f <anchored_hash>` as an independent Bitcoin-side check before relying on the bundle.

---

## 2. The five claims, layered

| #   | Claim                                                          | What proves it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **The hash is well-formed**                                    | BLAKE3 digest of a canonical representation of the source data: JCS/RFC 8785 structure, plus two documented divergences from a stock JCS implementation — NFC normalization of keys and string values, and exact-decimal numbers instead of ECMAScript doubles (`crates/olympus-crypto/src/canonical.rs` is authoritative). Same bytes on every machine.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 2   | **The hash is included in a Merkle tree at a specific index**  | The depth-32 BLAKE3 snapshot path served (ADR-0050) by `GET /monitor/proof/{content_hash}` (ADR-0048 step 4): the record's leaf and its path under the newest checkpoint that covers it fold to that checkpoint's `snapshot_root`, the index bits equal the claimed index, and the checkpoint's SLH-DSA signature verifies under a checkpoint key the verifier obtains independently. Reference implementation `olympus_crypto::checkpoint_v6::verify_record`, ported as `verify_record` in `verifiers/rust` and `clients/python` and `verifyRecord` in `verifiers/javascript`. A record with no covering checkpoint yet is reported pending, never served unsigned. No Groth16 proof and no verification key.                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 3   | **The scoped Merkle statement was signed by the Olympus node** | (a) One **SLH-DSA-SHA2-256s** (FIPS 205) signature by the node's checkpoint key, named by its key ID, over `OLY:CHECKPOINT:PQ:V1` and three digests: the root statement (`OLY:SNAP:ROOT:V3`: shard, snapshot root, tree size, timestamp), the append transition `prior_root → snapshot_root` (`OLY:SNAPSHOT:PERSIST:V2`), and the shard's BLAKE3 SMT root (`OLY:SMT:ROOT:V2`). `anchor_hash = BLAKE3(OLY:CHECKPOINT_ANCHOR:V3 \|\| pq_message \|\| lp(signature))` commits to that SLH-DSA signature; the external anchors in row 4 timestamp this digest. No Ed25519 signature over `anchor_hash` exists in bundle v9 (ADR-0048 step 5 item 2) — it would authenticate nothing the pinned SLH-DSA leg does not. Verifiable with the node's checkpoint SLH-DSA public key, obtained independently. Baby Jubjub signs no checkpoint.                                                                                                                                                                                                                                                                                                                                                                                                               |
| 4   | **The signed checkpoint existed by the timestamp**             | At least one external anchor, RFC 3161 or OpenTimestamps; see §1.1 for which checks fire online vs. offline and the env-var preconditions for each: <ul><li>**RFC 3161 TSA** — accredited authority signs `SHA-256(checkpoint)` at time `T`. Olympus enforces nonce-echo at submission; full cert-chain verification with `openssl ts -verify -in <receipt> -queryfile <hash> -CAfile <tsa-cert-chain>`.</li><li>**Sigstore Rekor (older receipts only; submission is disabled)** — append-only public transparency log. SET ECDSA verification at submission, against the log key resolved from the vendored Sigstore trust root by the entry's own `logID` (`OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` overrides it, for a private Rekor); independently verifiable via `rekor-cli get --uuid <UUID>`.</li><li>**OpenTimestamps** — the background cron (every 30 minutes by default) upgrades pending receipts only after finding a Bitcoin attestation on the expected branch. `metadata.phase == "upgraded"` records that structural claim; the operator must still run `ots verify <receipt> -f <file>` against Bitcoin before relying on it. No trust in the calendar is required after that independent verification succeeds.</li></ul> |
| 5   | **The redaction was correct** _(when applicable)_              | V5 signed-Merkle replay (ADR-0030 as superseded in part by ADR-0048): the verifier parses the redacted artifact, derives segment spans from the artifact rather than trusting bundle offsets, recomputes every revealed leaf, checks deterministic destruction of redacted spans, folds the BLAKE3 hiding leaves to the signed `original_root`, and verifies the issuer's SLH-DSA-SHA2-256s signature over the segment table against a pinned redaction issuer key. (Historical V4 bundles verify under Ed25519; V3/Poseidon-era bundles are refused.)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

Record path evidence carries `anchoring: "unanchored"` because it has no
history-consistency proof. A checkpoint bundle can carry `anchoring: "anchored"`
for that very same signed root when it includes a consistency proof. Neither
producer label means Bitcoin confirmation. See the
[three distinct statuses](checkpoint-bundle-schema.md#three-distinct-statuses)
for the inclusion, history-consistency and external timestamp claims.

Each row is independently verifiable. Any single row holding makes
the corresponding claim true; **the full chain together is robust to
single-point compromise** of the Olympus node, the TSA or the OTS
calendar, provided that both kinds of anchor were configured. With only one
anchor, the timestamp claim rests on that one service.

---

## 3. Independent verification — minimal commands

The verifier should not run Olympus's own desktop binary, because that
would delegate trust back to Olympus. Use the cross-language verifiers
in [`verifiers/`](../../verifiers/) instead — independent reference
implementations in Rust and JavaScript that re-derive the protocol's
primitives so the math is checkable without trusting any Olympus code.

The JavaScript checkpoint verifier checks a v9 bundle using the out-of-band
SLH-DSA public key, refuses superseded v8/v7/v6 bundles as UNANCHORED,
and refuses v5 and older (Poseidon/Baby Jubjub) bundles by name. No command below verifies a Groth16 proof: ADR-0045
retired Groth16, and the Rust verifier's former `verify` subcommand is
deleted.

```bash
# 1. BLAKE3 canonical digest (matches Olympus's hash on any machine)
echo -n '<canonical_json_bytes>' | b3sum

# 2. Record existence (ADR-0048 step 4; no Groth16). Save the body of
#    GET /monitor/proof/{content_hash} (no API key; 503 while no checkpoint
#    covers the record yet) and check it under a checkpoint SLH-DSA key from
#    an independent channel. --document checks the file's BLAKE3 against the
#    content hash; --checkpoint ties the result to a checkpoint you already
#    trust (for example one step 3 reported VALID). The verdict is
#    INCLUDED_AS_OF (exit 0) naming that checkpoint, never plain VALID;
#    INVALID exits 1, malformed input 2. Walkthrough with sample files:
#    verifiers/samples/record-evidence/. The Rust verifier's
#    `olympus-verifier verify-record` takes the same arguments.
(cd verifiers/javascript && node verify.js verify-record \
    --evidence <evidence.json> --pq-public-key <128-lowercase-hex> \
    --document <file> [--checkpoint <size>:<64-lowercase-hex-root>])

# 2b. Canonicalization + inclusion (ADR-0045 step 5; no Groth16). This
#     authenticates the fixed-image RISC Zero receipt and its fixed-width
#     journal, binds the expected source commitment, verifies the format-3
#     checkpoint's SLH-DSA signature (which covers the shard's SMT root)
#     under the checkpoint key you pin, folds the BLAKE3 SMT proof to that
#     root, and requires the leaf's value_hash to equal the receipt's
#     canonical_digest. <evidence.json> is the body of
#     GET /monitor/proof/blake3/{canonical_digest_hex}.
cargo run --release -- verify-canonicalization \
    --canonicalization-receipt-file <receipt.b64> \
    --source-commitment <64-lowercase-hex> \
    --smt-evidence <evidence.json> \
    --pq-public-key <128-lowercase-hex>
# The verifier derives the accepted RISC Zero image ID from the committed guest
# bytes and separately checks the committed .id pin; neither comes from the
# evidence. The checkpoint key must come from an independent channel, and it
# should be the key in force at the checkpoint's timestamp: the offline
# verifier cannot check key validity windows.

# 3. Verify a checkpoint bundle with an independently trusted key and a
#    pinned anchor. VALID (exit 0) requires --anchor to match the bundle's
#    carried anchor and the consistency proof to fold from it; without a
#    pin, a verified v9 bundle is UNANCHORED (exit 3), never VALID.
#    Superseded v8/v7/v6 also exit 3 but are refused without checking
#    signatures (reason superseded_schema_v8/v7/v6; witness superseded).
#    signed_at_unix is claimed-time. A v9 bundle carries optional witness
#    evidence: add --witness-pin <witnesses.json> (your own
#    trusted witness keys) for VALID_WITNESSED, and --require-witness to
#    make an unsatisfied witness exit 3 instead of plain VALID.
#    To practise first on a sample bundle (and two altered copies) with
#    the expected output for each, see verifiers/samples/checkpoint-bundle/.
cd verifiers/javascript
node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128-lowercase-hex> --anchor <size>:<64-lowercase-hex-root>

# 4. RFC 3161 TSA receipt (no Olympus code involved)
openssl ts -verify -in <rfc3161_receipt.tsr> \
    -queryfile <(printf '%s' '<checkpoint_hash_hex>' | xxd -r -p) \
    -CAfile <tsa-ca-chain.pem>

# 5. Older receipts only: Sigstore Rekor entry. Current builds do not
#    submit to Rekor, so skip this step if the checkpoint has no Rekor
#    receipt (no Olympus code involved at verify time;
#    metadata.set_verified=true asserts the SET was checked against the
#    log key resolved from the vendored Sigstore trust root (or from
#    OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM, if that override was set)
#    was verified at submission against the same log key).
rekor-cli get --uuid <rekor_uuid> --rekor_server https://rekor.sigstore.dev

# 6. OpenTimestamps + Bitcoin (no Olympus code involved, no Sigstore,
#    no TSA — just Bitcoin's public chain).
#    Requires metadata.phase == "upgraded" on the receipt row — the
#    upgrade cron (default every 30 min, see OLYMPUS_ANCHOR_OTS_UPGRADE_-
#    INTERVAL_SECS) preserves the pending receipt and inserts a versioned
#    Bitcoin-anchored successor once the calendar's OP_RETURN transaction
#    confirms. Export the successor receipt for this command. Verifying
#    a pending receipt with `ots verify` fails because no Bitcoin
#    commitment exists yet — that is the expected state for the first
#    few hours after submission.
ots verify <receipt.ots> -f <(printf '%s' '<checkpoint_hash_hex>' | xxd -r -p)
```

What counts as a complete run depends on what is being verified, because
the two bundle kinds carry different evidence:

- **A document proof** (steps 1 and 2, or 2b instead of 2 for a
  canonicalization bundle). Step 2/2b is the inclusion proof and is the
  evidence: it checks a signature by an authority key the verifier pinned
  independently, not anything the bundle asserts about itself. Skipping it because step 3 printed "All JS-side checks
  passed" is a common operator error and a real evidentiary gap — step 3
  verifies a checkpoint, not a document.
- **A checkpoint bundle** (steps 3–6). Step 3 completes the checkpoint
  verification: a bundle carries the one SLH-DSA signature (which also
  covers the append transition and the SMT root), the append path from
  `prior_root`, and the anchor hash, which commits to the SLH-DSA
  signature (see
  [`checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md)), and
  carries no document inclusion proof, so steps 2 and 2b do not apply to
  it. Steps 4–6 are checked against parties
  Olympus has no control over (the TSA, the Bitcoin chain and, for older receipts, the Rekor log)
  and are what support the "existed by the timestamp" claim.

---

## 4. Cryptographic primitives and why they are admissible

| Primitive         | Standard                                                                          | Peer review                                                                                                                                                                    |
| ----------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLAKE3            | BLAKE3 specification (O'Connor et al., 2020)                                      | Wide adoption (cargo, GnuTLS, Wireguard tooling). No published attacks.                                                                                                        |
| Ed25519           | RFC 8032                                                                          | Used by SSH, TLS 1.3, signal, GPG modern, US government in NIST FIPS-186-5.                                                                                                    |
| SLH-DSA-SHA2-256s | NIST FIPS 205 (2024), stateless hash-based signatures (SPHINCS+)                  | Selected in the NIST post-quantum standardisation process after multi-year public review; security rests only on the hash function (SHA-2). Signs every checkpoint (ADR-0048). |
| Poseidon (BN254)  | Grassi, Khovratovich, Rechberger et al. 2019 (eprint 2019/458)                    | Retired (ADR-0048 step 8): no checkpoint, snapshot tree, redaction bundle or signature uses it; Poseidon-era artifacts are refused by name. Listed only because historical bundles named it. |
| RISC Zero zkVM    | RISC-V execution proved with a STARK-based zkVM and recursive receipt compression | Open-source implementation and proof format; Olympus pins the guest program, toolchain version, builder image digest, and accepted receipt kind.                               |
| RFC 3161          | IETF RFC 3161 (2001), updated by RFC 5816                                         | Accepted as evidence in US federal cases; **eIDAS-recognised in the EU** (Regulation 910/2014).                                                                                |
| Sigstore Rekor    | Sigstore project (Linux Foundation / OpenSSF)                                     | Used by PyPI, npm, RubyGems, Kubernetes for package signing. Public, auditable. Older receipts only: current builds do not submit to it.                                                                                                |
| OpenTimestamps    | Todd 2016, currently maintained by the OTS project                                | Anchors via Bitcoin; Bitcoin transactions have themselves been admitted as evidence (e.g. _United States v. Costanzo_, 9th Cir. 2020).                                         |

All primitives are open standards with public peer review. None rely
on novel or proprietary cryptography. Under the **Daubert** factors
(testability, peer review, error rates, general acceptance) every
component is in the well-accepted region of the digital-evidence
landscape.

---

## 5. Trusted setup — retired

Earlier versions proved record inclusion with Groth16, which needs a
per-circuit **trusted setup ceremony**: whoever knows the setup's
trapdoor τ can forge proofs, so a court had to trust that at least one
ceremony contributor destroyed their share. Olympus only ever shipped a
single-contributor development ceremony, and production startup refused
to run against it (audit A-2/A-3/A-4).

ADR-0045 removed the need rather than running the ceremony:

- **Record existence** is the signed snapshot path itself (§2, row 2).
  A Merkle path under a signed root needs no setup; its security is
  that of BLAKE3 and the SLH-DSA checkpoint signature (ADR-0048 step 4).
- **Canonicalization** is a RISC Zero succinct receipt (STARK-based,
  transparent: no trusted setup) composed with a BLAKE3 SMT membership
  proof under a shard root that an SLH-DSA-signed checkpoint covers
  (ADR-0045 step 5).
- **Quorum** attestation is the explicit signature set, not a circuit.

The desktop binary has no Groth16 prover or verifier (ADR-0045 step 6),
and production startup no longer checks ceremony manifests. Step 7
deleted the circuits, ceremony keys and setup scripts.

---

## 6. Chain of custody — typical operator practice

A defensible operational pattern (recommended; not enforced by the
binary):

1. **Key persistence.** The Ed25519 signing key
   (`OLYMPUS_INGEST_SIGNING_KEY`), the independent object-redaction blinding
   secret (`OLYMPUS_REDACTION_BLIND_SECRET`), and the checkpoint SLH-DSA key
   (`OLYMPUS_CHECKPOINT_PQ_KEY_FILE`) are generated once on dedicated
   hardware, the public keys are registered with the parties who will
   verify (e.g. the agency's CA, a notary, the journalist's editor),
   and the private keys are stored in a hardware security module or
   sealed envelope. Ephemeral keys destroy the chain of custody for
   prior records.
2. **NTP-anchored timestamps.** The operating system clock is
   synchronised to a NIST or equivalent stratum-1 time source; logs
   record the NTP server in use at each checkpoint time.
3. **Append-only identity (with documented state mutations).**
   - No `UPDATE` or `DELETE` is performed on `peer_checkpoints`
     except the equivocation-detector's `equivocation_flag`.
   - `ingest_records` permits exactly two narrow UPDATEs: one-shot
     attach of `zk_bundle` (NULL → set; retired by ADR-0045, so no code path
     writes it and the column is dropped in step 7) and a snapshot-column
     back-fill that fills in `(snapshot_root, snapshot_index,
snapshot_size, snapshot_path)` for rows that pre-dated the
     persistence migration.
   - `anchor_receipts` is append-only for **identity** (id,
     anchor_kind, anchored_hash, checkpoint_id, target,
     submitted_at) and evidence (`receipt_blob`, `metadata`). An OTS upgrade
     preserves the pending receipt and inserts a linked, versioned successor
     containing the Bitcoin-anchored blob and `phase: upgraded` metadata; it
     does not replace the pending row's evidence in place. The successor's
     `verified_at` is NULL: its Bitcoin attestation is not yet checked. If it
     matches an operator-pinned block header, a further successor records
     `bitcoin_attestation_verified: true` and a non-NULL `verified_at`. That
     check trusts the operator's header export, so a relying party still runs
     its own Bitcoin-aware verifier. On the pending row, only OTS retry counters,
     timestamps, bounded error summaries, and lease fields may mutate. Those
     operational fields do not alter receipt identity or claim that Bitcoin
     verification succeeded. Original RFC 3161 / Rekor blobs are likewise
     preserved verbatim.
   - `own_checkpoints` is strictly INSERT-only (PR
     [#1165](https://github.com/OlympusLedgerOrg/Olympus/pull/1165))
     plus a v2 scoped uniqueness constraint on `(format_version,
checkpoint_scope, shard_id, ledger_root, tree_size)` with `ON CONFLICT DO
NOTHING` (migration 0051). Equal snapshots in different shards do not
     collide, and no shard snapshot is labeled global.
     There is no UPDATE or DELETE path through application code.
4. **Bundled receipts.** Every published checkpoint can be exported
   via the admin endpoint `GET /api/admin/checkpoints/{id}/bundle`
   (added by PR
   [#1168](https://github.com/OlympusLedgerOrg/Olympus/pull/1168)).
   The bundle includes the cryptographic layers the schema below lists
   (no Groth16 proof since ADR-0045) and any external
   anchor receipts the node holds (via the existing `/anchors?checkpoint_id=<id>`
   endpoint). Bundle schema:
   [`docs/reference/checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md).
   For court-grade bundles, wait until the OTS rows have
   `metadata.phase == "upgraded"` before publishing — bundling a
   pending OTS receipt forces the verifier to either trust the
   calendar separately or wait for the cron, both of which weaken
   the "no trust in any private party" claim.
5. **Periodic public posting.** A digest of the latest checkpoint
   ID + snapshot root is published at a fixed cadence (RSS,
   mailing-list, governmental gazette, etc.) so opposing counsel can
   cite a public record predating the dispute.

### 6.1 Bundle byte-identity and checkpoint key rotation

Bundle v9 carries no Ed25519 block and no Ed25519 anchor key exists
(ADR-0048 step 5 item 2); the historical Ed25519 columns (migration
0042) stay in the row for history and are not served to monitors or
carried in v9 bundles. A format-3 row stores its SLH-DSA signature and names its
signer only by key ID; export resolves the public key from a pin in
`OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` with that key ID, else from this
node's own loaded key when the ID matches, and verifies the row before
serving it. Once the node has accepted an ADR-0041 trust list, neither
counts: the key must hold `checkpoint_authority` in the Active list, with
a window covering the checkpoint's timestamp. The key is never read from
the row. The producer refuses (409 Conflict) a row whose key resolves
nowhere, a row that fails verification, and a format 1/2 (Poseidon-era)
row, which it names as predating the BLAKE3 snapshot tree.

Consequence for rotation:

- A re-export is not a substitute for the originally delivered file. Even
  with identical export options and witness state, v9 serializes the same
  format-3 checkpoint differently from v8; the signed statement and
  anchor hash can be unchanged while the exported bytes differ. If exact
  bytes matter, preserve the original bundle, timestamp proofs, matching
  verifier version, and independently obtained trust inputs.
- After rotating the checkpoint SLH-DSA key, old checkpoints export
  only while the retired key stays pinned in
  `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` (labelled by its key ID). Pin
  it before switching keys. A validity window on the pin bounds every
  use of that key: the node refuses to sign under it outside the window,
  and exports, verifies and serves only checkpoints whose timestamp the
  window covers, so close the old key's window at the switch, not before. Once the
  node has accepted an ADR-0041 trust list, the pin does not keep them
  exportable: every renewal must carry the retired key's closed window
  forward (ADR-0041 Amendment 2). If one omits it, that key's checkpoints
  no longer export, and a shard whose retained checkpoints all used that
  key can no longer be checkpointed. A later list cannot undo this,
  because it may only carry forward what its predecessor granted. No list
  covers checkpoints from before the first one, so export those before
  accepting it. Escrowing the old private key remains prudent, but export
  needs only the public key.
- Rotating the Ed25519 ingest signing key does not affect checkpoint
  bundles: no Ed25519 key signs checkpoint evidence in v9, and the
  ingest key is never an anchor fallback. There is still **no in-band
  revocation mechanism for compromised old keys** for the remaining
  classical uses (e.g. legacy redaction); operators must publish an
  out-of-band revocation notice (e.g. governmental gazette, public
  mailing-list). **An in-band PKI revocation mechanism is a v1.0
  roadmap item, not a v0.10 promise.**

The audit reports in
[`docs/audits/archive/SECURITY_AUDIT_REPORT_V5.md`](../audits/archive/SECURITY_AUDIT_REPORT_V5.md)
describe the threat model the code is hardened against; the
2026-06-02 follow-up audit is summarised inline in §0 above.

---

## 7. What Olympus does NOT prove

- **Identity of the submitter.** A signature only proves a key
  signed; binding a key to a real person is an out-of-band procedure
  (notary, government ID, key-signing ceremony).
- **Truth of the content.** Inclusion of a document in the ledger
  does not assert the document is accurate; only that the document,
  byte-for-byte, was in this state when committed.
- **Continuity of the federation.** If every Olympus node is offline,
  no new checkpoints are produced. Existing receipts (especially OTS
  → Bitcoin) remain verifiable indefinitely.
- **Revocation of compromised signing keys.** See §6.1. v0.10 has no
  in-band mechanism for revoking a previously-published checkpoint
  SLH-DSA key (or a remaining classical key); revocation is an
  out-of-band publishing concern.

---

## 8. Anchoring infrastructure — file-level pointers for the expert witness

| Concern                                                      | Source                                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `anchor_receipts` schema and durable retry/idempotency state | [`migrations/0026_add_anchor_receipts.sql`](../../migrations/0026_add_anchor_receipts.sql) + [`migrations/0052_harden_anchor_retry_state.sql`](../../migrations/0052_harden_anchor_retry_state.sql)                                                                                                             |
| `own_checkpoints` schema and v2 scope                        | [`migrations/0041_add_own_checkpoints.sql`](../../migrations/0041_add_own_checkpoints.sql) + [`migrations/0042_own_checkpoints_ed25519_sig.sql`](../../migrations/0042_own_checkpoints_ed25519_sig.sql) + [`migrations/0051_harden_checkpoint_identity.sql`](../../migrations/0051_harden_checkpoint_identity.sql) |
| Own-checkpoint producer                                      | [`src-tauri/src/anchoring/own_checkpoint.rs`](../../src-tauri/src/anchoring/own_checkpoint.rs)                                                                                                                                                                                                               |
| Anchor cron                                                  | [`src-tauri/src/anchoring/cron.rs`](../../src-tauri/src/anchoring/cron.rs)                                                                                                                                                                                                                                   |
| RFC 3161 client implementation                               | [`src-tauri/src/anchoring/rfc3161.rs`](../../src-tauri/src/anchoring/rfc3161.rs)                                                                                                                                                                                                                             |
| RFC 3161 TSTInfo binding verification (audit M-A1)           | [`src-tauri/src/anchoring/tstinfo.rs`](../../src-tauri/src/anchoring/tstinfo.rs)                                                                                                                                                                                                                             |
| Sigstore Rekor client (submission disabled)                                        | [`src-tauri/src/anchoring/rekor.rs`](../../src-tauri/src/anchoring/rekor.rs)                                                                                                                                                                                                                                 |
| OpenTimestamps client (submit + upgrade)                     | [`src-tauri/src/anchoring/ots.rs`](../../src-tauri/src/anchoring/ots.rs)                                                                                                                                                                                                                                     |
| OTS bounded Timestamp parser/merger                          | [`src-tauri/src/anchoring/ots_tree.rs`](../../src-tauri/src/anchoring/ots_tree.rs) + [`src-tauri/src/anchoring/ots_format.rs`](../../src-tauri/src/anchoring/ots_format.rs)                                                                                                                                     |
| OTS upgrade cron                                             | [`src-tauri/src/anchoring/upgrade_cron.rs`](../../src-tauri/src/anchoring/upgrade_cron.rs)                                                                                                                                                                                                                   |
| Domain-separated v2 statement and anchor digests             | `checkpoint_signing_message_v2` / `checkpoint_anchor_hash_v2` in [`src-tauri/src/anchoring/mod.rs`](../../src-tauri/src/anchoring/mod.rs)                                                                                                                                                                    |
| Admin bundle export endpoint (PR #1168)                      | `GET /api/admin/checkpoints/{id}/bundle` in [`src-tauri/src/api/checkpoint_bundle.rs`](../../src-tauri/src/api/checkpoint_bundle.rs)                                                                                                                                                                         |
| Bundle schema specification                                  | [`docs/reference/checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md)                                                                                                                                                                                                                                         |
| Per-anchor receipt export                                    | `GET /anchors/{id}/receipt` returns the raw receipt with the correct Content-Type for offline verification.                                                                                                                                                                                               |
| Cross-language verifiers                                     | [`verifiers/{rust,javascript}/`](../../verifiers/)                                                                                                                                                                                                                                                           |
| Standalone Rust verifier (`verify-canonicalization`)         | [`verifiers/rust/src/bin/verify.rs`](../../verifiers/rust/src/bin/verify.rs)                                                                                                                                                                                                                                 |
| JS `verify-checkpoint --bundle` (PR #1168)                   | [`verifiers/javascript/verify.js`](../../verifiers/javascript/verify.js)                                                                                                                                                                                                                                     |
| Federation checkpoint binding (audit F-1 / F-RT-1)           | [`src-tauri/src/federation/verify.rs`](../../src-tauri/src/federation/verify.rs) — `verify_checkpoint_proof`                                                                                                                                                                                                 |

---

## 9. Contact points for verification

- **General verification questions / sample bundle requests:** open an
  issue in the Olympus repository.
- **Disputed proof / counterexample:** file a Security report per
  [`SECURITY.md`](../../SECURITY.md). Olympus operators are bound by the
  security disclosure policy described therein; a proof that
  contradicts the audit log is treated as a critical incident.
- **Expert testimony:** Olympus operators do not provide expert
  witnesses for or against individual proofs. The cross-language
  verifiers are designed so that an opposing party's own expert can
  do the verification on their own equipment without trusting any
  Olympus-controlled software.

---

_This document is updated alongside the codebase. Last refreshed at
the same git commit as the rest of v0.10 (see `git log -1` of this
file). Red-team reconciliation: 2026-06-02._
