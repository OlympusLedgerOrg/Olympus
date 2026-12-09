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

Olympus v0.10 is **not** court-ready by the strictest possible reading
of this document until the production Groth16 Phase 2 ceremony has
run. The red-team fixes formerly tracked as OTS-1, OTS-2, GRV-1, and
CKPT-1 are implemented in the current tree:

- OTS upgrade re-verifies the upgraded blob against the original
  anchored hash before marking a receipt upgraded.
- Calendar / TSA / Rekor responses are capped at 10 MiB.
- The standalone Groth16 verifier caps `nPublic` and public-signal
  length before expensive MSM work.
- v2 `own_checkpoints` are explicitly shard-scoped and deduplicate on
  `(format_version, checkpoint_scope, shard_id, ledger_root, tree_size)`.

The remaining hard gate is the trusted setup. §5 describes the
standard required for a production deployment; the shipped dev
artifacts use a single-contributor ceremony that the production
startup gate refuses to run against (`OLYMPUS_ENV=production` exits
with code 2 on a single-contributor manifest — see PR #1164 / audit
A-2). The binary will not boot in production mode until a real
multi-contributor ceremony has run and its manifest replaces the dev
one. **A v0.10 binary running in dev mode against a
single-contributor ceremony is not suitable for adversarial
proceedings.** v1.0 ships the production ceremony.

Sections 1–9 describe the current v0.10 behavior. References to
merged red-team work cite the implementing source file or migration.

---

## 1. The single sentence

> "On date `T`, an Olympus node produced shard `S`'s Merkle root `R`
> covering tree size `N`, signed the complete scoped statement with key `K`, and registered the existence
> of that signed state with up to three independent third-party services
> (`RFC 3161`, `Sigstore Rekor`, `OpenTimestamps`)."

"Up to three" because the three anchor backends are independently
opt-in via env vars (see §1.1). A node with zero `OLYMPUS_ANCHOR_*`
URLs configured runs in **producer-only mode**: it still writes a
locally-signed `own_checkpoints` row each cron tick but issues no
external anchor receipts. That row is not court evidence by itself —
the court-evidence claim requires at least one of the three external
anchors to fire.

Everything below is a structured way of demonstrating the single
sentence and showing how each link in the chain resists tampering.

---

### 1.1 What the v0.10 binary actually enforces online

Anchoring infrastructure lands in stages. This callout pins which
checks the **running node** enforces in v0.10 versus which rely on
**offline tools** (`openssl ts -verify`, `rekor-cli`, `ots verify`).
If you are presenting a bundle in court, both layers matter — online
enforcement makes the receipt fresh and non-replayable; offline tools
re-verify the cryptography on the opposing party's own hardware.

> **Anchoring is conditional on operator configuration.** Each of the
> three backends fires only when its env var is set:
>
> | Backend        | Enable via                                                                                                                     |
> | -------------- | ------------------------------------------------------------------------------------------------------------------------------ |
> | RFC 3161       | `OLYMPUS_ANCHOR_RFC3161_URL`                                                                                                   |
> | Sigstore Rekor | `OLYMPUS_ANCHOR_REKOR_URL`                                                                                                     |
> | OpenTimestamps | `OLYMPUS_ANCHOR_OTS_CALENDARS` **and** an operator-reviewed Bitcoin Core header export in `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS` |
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
| **RFC 3161 TSA**   | Submission, strict message-imprint + nonce checks, CMS signature and ESS signer-certificate verification, and X.509 chain validation with the timestamp-signing certificate purpose at token `genTime`. Windows requires operator-reviewed PEM/DER roots listed in `OLYMPUS_ANCHOR_RFC3161_TRUST_ROOTS` and does not use the current-user ROOT store; Unix retains system roots and can add the same pinned roots. Invalid receipts are not stored.                                                                                                                                                                                                                                                                                                                                                                                                                                       | `openssl ts -verify` against the TSA cert chain remains the independent expert-witness cross-check on a separate verification host; the Windows application verifier itself has no OpenSSL dependency. |
| **Sigstore Rekor** | Submission, response shape parse, **signedEntryTimestamp ECDSA-P-256 verification** (audit M-A2 — refuses unsigned-by-log receipts). The log key is resolved from the vendored Sigstore trust root (`src-tauri/vendor/sigstore/trusted_root.json`) by the entry's own `logID`, checked against that key's validity window at the entry's `integratedTime`; `OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` overrides it and remains the way to point at a private Rekor. If neither resolves, production refuses to store the receipt and dev stores it with `metadata.set_verified=false` plus a warning. Receipt responses are capped at 10 MiB and error diagnostics at 8 KiB.                                                                                                                                                                                                                       | `rekor-cli get --uuid <UUID>` to confirm the entry is still in the log + verifiable inclusion proof                                                                                                    |
| **OpenTimestamps** | Submission (pending receipt) + **periodic upgrade cron** (default 6h). Durable leases deduplicate submissions by kind/hash/target and rotate pending upgrades through bounded backoff instead of retrying the same oldest rows. The cron parses and merges the exact commitment-rooted receipt tree, then looks up the terminal height in the operator-pinned mainnet header manifest. It recomputes the 80-byte header hash, enforces the mainnet proof-of-work target bound, verifies the header's own proof of work, and requires the OTS terminal message to equal the header's raw Merkle-root field. Only then does it insert an immutable successor with `bitcoin_attestation_verified=true` and a non-NULL `verified_at`; absent, stale, malformed, or mismatching header data leaves the receipt pending. Receipt responses are capped at 10 MiB and error diagnostics at 8 KiB. | `ots verify <receipt>` against an independently maintained Bitcoin Core node remains the recommended independent reproduction.                                                                         |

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
by height. Atomically replace the manifest when new OTS heights become
available; Olympus reloads and revalidates it before leasing pending receipts.

**Operator checklist before relying on the bundle in court:**

- [ ] At least one `OLYMPUS_ANCHOR_*` URL is set. (Without any, the bundle is producer-only — no court evidence.)
- [ ] Rekor rows show `metadata.set_verified=true`. For the public-good log this needs no configuration — the key comes from the vendored Sigstore trust root. `OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` is required only for a private Rekor instance, which by definition is not in that root.
- [ ] `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS` points to a current manifest exported from an independently controlled, fully validating Bitcoin Core node. A calendar URL without this manifest can create pending receipts but cannot create verified successors.
- [ ] At least one anchor cron tick has elapsed since each receipt was submitted (otherwise the OTS row may still be pending).
- [ ] RFC 3161 rows show `metadata.nonce_echo_verified=true`, `metadata.cms_signature_verified=true`, and `metadata.certificate_chain_verified=true`; Rekor rows show `metadata.set_verified=true`. For OTS, require `metadata.phase='upgraded'`, `metadata.bitcoin_attestation_verified=true`, `metadata.bitcoin_header_pow_verified=true`, `metadata.bitcoin_header_merkle_root_verified=true`, and a non-NULL `verified_at`.
- [ ] Each row in `anchor_receipts` has a non-NULL `checkpoint_id` joining back to an `own_checkpoints` row (PR #1165 closure). A NULL `checkpoint_id` is a pre-#1165 row whose audit trail cannot be reconstructed from the bundle alone.
- [ ] For OTS rows: run `ots verify <upgraded_receipt> -f <anchored_hash>` as an independent Bitcoin-side check before relying on the bundle.

---

## 2. The five claims, layered

| #   | Claim                                                          | What proves it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **The hash is well-formed**                                    | BLAKE3 digest of a canonical representation of the source data: JCS/RFC 8785 structure, plus two documented divergences from a stock JCS implementation — NFC normalization of keys and string values, and exact-decimal numbers instead of ECMAScript doubles (`crates/olympus-crypto/src/canonical.rs` is authoritative). Same bytes on every machine.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 2   | **The hash is included in a Merkle tree at a specific index**  | Groth16 zero-knowledge inclusion proof produced by the `document_existence` circuit (`proofs/circuits/document_existence.circom`). Verifiable against the published verification key in `proofs/keys/verification_keys/document_existence_vkey.json`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 3   | **The scoped Merkle statement was signed by the Olympus node** | Two-layer signature: (a) **Baby Jubjub EdDSA-Poseidon** over the v2 statement digest binding format version, scope=`shard`, `shard_id`, root, tree size, timestamp, and authority hash; (b) **Ed25519** (RFC 8032) over `anchor_hash = BLAKE3(OLY:CHECKPOINT_ANCHOR:V2 \|\| version \|\| lp(scope) \|\| lp(shard) \|\| lp(root) \|\| size \|\| timestamp \|\| lp(authority) \|\| lp(sig_r8x_dec) \|\| lp(sig_r8y_dec) \|\| lp(sig_s_dec))`, pinned at emission time. Verifiable with the node's published Ed25519 key and BJJ authority pubkey (`(Ax, Ay)`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 4   | **The signed checkpoint existed by the timestamp**             | Three independent anchors, see §1.1 for which checks fire online vs. offline and the env-var preconditions for each: <ul><li>**RFC 3161 TSA** — accredited authority signs `SHA-256(checkpoint)` at time `T`. Olympus enforces nonce-echo at submission; full cert-chain verification with `openssl ts -verify -in <receipt> -queryfile <hash> -CAfile <tsa-cert-chain>`.</li><li>**Sigstore Rekor** — append-only public transparency log. SET ECDSA verification at submission, against the log key resolved from the vendored Sigstore trust root by the entry's own `logID` (`OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM` overrides it, for a private Rekor); independently verifiable via `rekor-cli get --uuid <UUID>`.</li><li>**OpenTimestamps** — the background cron (default 6h cadence) upgrades pending receipts only after finding a Bitcoin attestation on the expected branch. `metadata.phase == "upgraded"` records that structural claim; the operator must still run `ots verify <receipt> -f <file>` against Bitcoin before relying on it. No trust in the calendar is required after that independent verification succeeds.</li></ul> |
| 5   | **The redaction was correct** _(when applicable)_              | ADR-0030 V3 signed-Merkle replay: the verifier parses the redacted artifact, derives segment spans from the artifact rather than trusting bundle offsets, recomputes every revealed leaf, checks deterministic destruction of redacted spans, folds the leaves to the signed `original_root`, and verifies the issuer Ed25519 signature over the segment table.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

Each row is independently verifiable. Any single row holding makes
the corresponding claim true; **the full chain together is robust to
single-point compromise** of any one of: the Olympus node, the TSA,
the Rekor log, or the OTS calendar — subject to the v0.10 court-
readiness caveat in §0 (the shipped single-contributor dev ceremony).

---

## 3. Independent verification — minimal commands

The verifier should not run Olympus's own desktop binary, because that
would delegate trust back to Olympus. Use the cross-language verifiers
in [`verifiers/`](../verifiers/) instead — independent reference
implementations in Rust and JavaScript that re-derive the protocol's
primitives so the math is checkable without trusting any Olympus code.

The JavaScript checkpoint verifier checks a v5 bundle using the out-of-band
SLH-DSA public key. The standalone Rust commands below still apply to the
document-proof formats that carry Groth16.

```bash
# 1. BLAKE3 canonical digest (matches Olympus's hash on any machine)
echo -n '<canonical_json_bytes>' | b3sum

# 2. Groth16 verification — Rust verifier
cd verifiers/rust
cargo run --release -- verify \
    --circuit document_existence \
    --vkey ../../proofs/keys/verification_keys/document_existence_vkey.json \
    --proof <proof.json> \
    --public-signals <signals.json>
# Output includes:  vkey blake3: <64 hex chars>
# Cross-check this digest against the published vkey fingerprint —
# the BLAKE3 ties the verification to the exact vkey bytes, not the
# `--circuit` label (which is cosmetic).

# 2b. Canonicalization + inclusion (ADR-0045 step 5; no Groth16). This
#     authenticates the fixed-image RISC Zero receipt and its fixed-width
#     journal, binds the expected source commitment, verifies the shard root's
#     SmtRootAttestation under the authority key you pin, folds the BLAKE3 SMT
#     proof to that root, and requires the leaf's value_hash to equal the
#     receipt's canonical_digest. <evidence.json> is the body of
#     GET /monitor/proof/blake3/{canonical_digest_hex}.
cargo run --release -- verify-canonicalization \
    --canonicalization-receipt-file <receipt.b64> \
    --source-commitment <64-lowercase-hex> \
    --smt-evidence <evidence.json> \
    --authority-x <decimal> --authority-y <decimal>
# The verifier derives the accepted RISC Zero image ID from the committed guest
# bytes and separately checks the committed .id pin; neither comes from the
# evidence. The authority key must come from an independent channel: an
# SmtRootAttestation signs no timestamp, so pin the key in force at the
# checkpoint.

# 3. Verify a checkpoint bundle v5 with an independently trusted key.
cd verifiers/javascript
node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128-lowercase-hex>

# 4. RFC 3161 TSA receipt (no Olympus code involved)
openssl ts -verify -in <rfc3161_receipt.tsr> \
    -queryfile <(printf '%s' '<checkpoint_hash_hex>' | xxd -r -p) \
    -CAfile <tsa-ca-chain.pem>

# 5. Sigstore Rekor entry (no Olympus code involved at verify time;
#    metadata.set_verified=true asserts the SET was checked against the
#    log key resolved from the vendored Sigstore trust root (or from
#    OLYMPUS_ANCHOR_REKOR_PUBKEY_PEM, if that override was set)
#    was verified at submission against the same log key).
rekor-cli get --uuid <rekor_uuid> --rekor_server https://rekor.sigstore.dev

# 6. OpenTimestamps + Bitcoin (no Olympus code involved, no Sigstore,
#    no TSA — just Bitcoin's public chain).
#    Requires metadata.phase == "upgraded" on the receipt row — the
#    upgrade cron (default every 6h, see OLYMPUS_ANCHOR_OTS_UPGRADE_-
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
  evidence: it checks Groth16 against the published vkey, a party Olympus
  does not control. Skipping it because step 3 printed "All JS-side checks
  passed" is a common operator error and a real evidentiary gap — step 3
  verifies a checkpoint, not a document.
- **A checkpoint bundle v5** (steps 3–6). Step 3 completes the checkpoint
  verification: a v5 bundle carries the SLH-DSA and BJJ signatures, the
  signed append witness, the SMT-root attestation and the anchor hash, and
  carries **no** Groth16 proof or public signals, so the Rust commands in
  steps 2 and 2b do not apply to it. Steps 4–6 are checked against parties
  Olympus has no control over (the TSA, the Rekor log, the Bitcoin chain)
  and are what support the "existed by the timestamp" claim.

---

## 4. Cryptographic primitives and why they are admissible

| Primitive                  | Standard                                                                                                                                                 | Peer review                                                                                                                                                                                                                                  |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLAKE3                     | BLAKE3 specification (O'Connor et al., 2020)                                                                                                             | Wide adoption (cargo, GnuTLS, Wireguard tooling). No published attacks.                                                                                                                                                                      |
| Ed25519                    | RFC 8032                                                                                                                                                 | Used by SSH, TLS 1.3, signal, GPG modern, US government in NIST FIPS-186-5.                                                                                                                                                                  |
| Baby Jubjub EdDSA-Poseidon | iden3 reference impl (Belles-Muñoz, Whitehat et al.); permissive re-implementation at [`crates/babyjubjub-permissive`](../crates/babyjubjub-permissive). | Used by Polygon Hermez, Iden3, Privacy & Scaling Explorations zkSNARK stack. The permissive crate is byte-for-byte compatible with the iden3 reference (parity tests in [`crates/babyjubjub-permissive/`](../crates/babyjubjub-permissive)). |
| Poseidon (BN254)           | Grassi, Khovratovich, Rechberger et al. 2019 (eprint 2019/458)                                                                                           | Standard ZK-friendly hash; deployed in Zcash, Polygon Hermez, Mina, dozens of zkSNARK projects.                                                                                                                                              |
| Groth16                    | Groth 2016 (eprint 2016/260)                                                                                                                             | The de-facto SNARK system since 2016; used in Zcash Sapling, Tornado Cash, every major Circom-based deployment.                                                                                                                              |
| RISC Zero zkVM             | RISC-V execution proved with a STARK-based zkVM and recursive receipt compression                                                                        | Open-source implementation and proof format; Olympus pins the guest program, toolchain version, builder image digest, and accepted receipt kind.                                                                                             |
| RFC 3161                   | IETF RFC 3161 (2001), updated by RFC 5816                                                                                                                | Accepted as evidence in US federal cases; **eIDAS-recognised in the EU** (Regulation 910/2014).                                                                                                                                              |
| Sigstore Rekor             | Sigstore project (Linux Foundation / OpenSSF)                                                                                                            | Used by PyPI, npm, RubyGems, Kubernetes for package signing. Public, auditable.                                                                                                                                                              |
| OpenTimestamps             | Todd 2016, currently maintained by the OTS project                                                                                                       | Anchors via Bitcoin; Bitcoin transactions have themselves been admitted as evidence (e.g. _United States v. Costanzo_, 9th Cir. 2020).                                                                                                       |

All primitives are open standards with public peer review. None rely
on novel or proprietary cryptography. Under the **Daubert** factors
(testability, peer review, error rates, general acceptance) every
component is in the well-accepted region of the digital-evidence
landscape.

---

## 5. Trusted setup and what it means

The Groth16 proving system requires a **trusted setup ceremony** —
parameters generated once, then used forever for that specific
circuit. Olympus uses a two-phase setup:

- **Phase 1 ("Powers of Tau")** — universal, multi-party. Olympus
  consumes the public Hermez/Polygon ceremony output
  (`powersOfTau28_hez_final_20.ptau`, BLAKE2b
  `89a66eb5590a1c94e3f1ee0e72acf49b1669e050bb5f93c73b066b564dca4e0c…`),
  which had ~140 independent contributors and is auditable at
  <https://github.com/iden3/snarkjs#7-prepare-phase-2>.
- **Phase 2** — per-circuit. For **v1.0** releases Olympus runs a
  multi-contributor ceremony orchestrated by
  [`proofs/phase2_ceremony.sh`](../proofs/phase2_ceremony.sh) with
  ≥ 3 independent parties. Each contributor's identity and
  `contributionHash` are recorded in
  [`proofs/keys/PROVENANCE.md`](../proofs/keys/PROVENANCE.md).
  The final zkey is committed publicly via a random-beacon step
  (`snarkjs zkey beacon`) so the final state is auditable post-hoc.

**Why this matters to a court:** even a malicious contributor cannot
forge proofs unless they collude with **every** other contributor.
Standard Groth16 security: an adversary needs to know the
trapdoor τ, which only exists if every Phase 1 contributor _and_ every
Phase 2 contributor was malicious and shared their entropy.

### 5.1 v0.10 ceremony status — explicit honesty

**v0.10 ships with a single-contributor dev Phase 2 ceremony unless the
operator replaces the artifacts.** The
manifest in `proofs/keys/manifests/<circuit>_manifest.json` has
exactly one contribution, and `ceremony_id` starts with the literal
prefix `olympus-dev-`. Three runtime gates make this dev-mode-only
(PR [#1164](https://github.com/OlympusLedgerOrg/Olympus/pull/1164),
audit A-2/A-3/A-4):

- **A-2:** production startup (`OLYMPUS_ENV=production`) refuses unless the
  manifest has at least three **distinct, authenticated, currently trusted
  BJJ contributor identities**. Contributor signatures bind the ceremony,
  circuit, exact index, contributor id/key, input/output/chain hashes, and
  timestamp. Repeated rows from one key count once. The release verifier uses
  the same gate with `--minimum-authenticated-contributors 3`; its trust policy
  comes from `OLYMPUS_CEREMONY_TRUSTED_CONTRIBUTORS_JSON`.
- **A-3:** production startup refuses any manifest whose coordinator
  pubkey equals the bootstrap pubkey (self-attestation).
- **A-4:** production startup refuses any manifest whose
  `ceremony_id` begins with `olympus-dev-`.

Dev mode (any `OLYMPUS_ENV` value other than `production`) logs each
as a warning and continues. **A v0.10 binary running in dev mode
against the shipped dev manifest is therefore explicitly not
court-ready**: the single dev contributor knows the trapdoor τ and
could forge proofs.

v1.0 ships with a real multi-contributor Phase 2 ceremony. Until
then, an operator who wants to run Olympus in a court-grade context
must:

1. Run [`proofs/phase2_ceremony.sh`](../proofs/phase2_ceremony.sh)
   with ≥ 3 independent contributors.
2. Replace the dev manifests in `proofs/keys/manifests/` with the
   new ones.
3. Add the coordinator pubkey to
   `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON`.
4. Populate `OLYMPUS_CEREMONY_TRUSTED_CONTRIBUTORS_JSON` with the independently
   verified contributor keys and validity windows.
5. Boot the binary with `OLYMPUS_ENV=production` — startup will
   refuse if any of A-2/A-3/A-4 still fires.

For pre-v1.0 binaries, the disclaimer at the top of
[`proofs/setup_circuits.sh`](../proofs/setup_circuits.sh) is the same
warning in code form — the single-contributor dev path is **not**
production-safe and should not be relied on in adversarial contexts.

---

## 6. Chain of custody — typical operator practice

A defensible operational pattern (recommended; not enforced by the
binary):

1. **Key persistence.** The Ed25519 signing key
   (`OLYMPUS_INGEST_SIGNING_KEY`), the independent object-redaction blinding
   secret (`OLYMPUS_REDACTION_BLIND_SECRET`), and the Baby Jubjub authority key
   (`OLYMPUS_BJJ_AUTHORITY_KEY`) are generated once on dedicated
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
     `verified_at` remains NULL and its metadata explicitly says the Bitcoin
     attestation is unverified; only an independent Bitcoin-aware verifier can
     establish the chain claim. On the pending row, only OTS retry counters,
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
   The bundle includes the four cryptographic layers (anchor hash,
   Ed25519, BJJ-EdDSA-Poseidon, Groth16) and the three external
   anchor receipts (via the existing `/anchors?checkpoint_id=<id>`
   endpoint). Bundle schema:
   [`docs/checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md).
   For court-grade bundles, wait until the OTS rows have
   `metadata.phase == "upgraded"` before publishing — bundling a
   pending OTS receipt forces the verifier to either trust the
   calendar separately or wait for the cron, both of which weaken
   the "no trust in any private party" claim.
5. **Periodic public posting.** A digest of the latest checkpoint
   ID + ledger root is published at a fixed cadence (RSS,
   mailing-list, governmental gazette, etc.) so opposing counsel can
   cite a public record predating the dispute.

### 6.1 Bundle byte-identity and BJJ key rotation

The Ed25519 signature in the bundle is **pinned at checkpoint
emission time** in the `own_checkpoints` row (PR #1168 + migration
0042), and the BJJ authority pubkey coordinates `(Ax, Ay)` are read
from the row's own pinned `authority_pubkey_x/y` columns — never from
the node's current in-memory key — with a Poseidon-hash check that
they match the row's stored `authority_pubkey_hash`. The producer
refuses (409 Conflict) only when the row itself is internally
inconsistent (missing pinned coordinates on a pre-pinning legacy row,
or a coordinate/hash mismatch indicating tampering).

Consequence for rotation:

- Re-exporting an unchanged checkpoint row produces a byte-identical
  bundle.
- Rotating the BJJ authority key does **not** block export of old
  checkpoints: each row carries its issuing pubkey, and the
  authority-key registry (migration 0056) keeps the retired key in
  the trusted-issuer set with a bounded validity window. Escrowing
  the old private key remains prudent (it is the only way to ever
  re-_sign_ anything historical), but it is no longer required merely
  to export evidence.
- After rotating the Ed25519 ingest signing key, the embedded
  signature in the bundle is still verifiable against the
  `ed25519_pubkey_hex` field (which records the _issuing_ pubkey).
  But there is **no in-band revocation mechanism for compromised old
  keys** — if an old Ed25519 private key is later stolen, old
  bundles still verify against the embedded pubkey. Operators must
  publish an out-of-band revocation notice (e.g. governmental
  gazette, public mailing-list) and downstream verifiers must
  cross-check the bundle's `ed25519_pubkey_hex` against the live
  revocation list. **An in-band PKI revocation mechanism is a v1.0
  roadmap item, not a v0.10 promise.**

The audit reports in
[`docs/audits/archive/SECURITY_AUDIT_REPORT_V5.md`](audits/archive/SECURITY_AUDIT_REPORT_V5.md)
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
  in-band mechanism for revoking a previously-published Ed25519 or
  BJJ pubkey; revocation is an out-of-band publishing concern.
- **Trustworthiness of the v0.10 ceremony.** See §0 and §5.1. v0.10
  ships with a single-contributor dev ceremony; production startup
  refuses to run against it.

---

## 8. Anchoring infrastructure — file-level pointers for the expert witness

| Concern                                                      | Source                                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `anchor_receipts` schema and durable retry/idempotency state | [`migrations/0026_add_anchor_receipts.sql`](../migrations/0026_add_anchor_receipts.sql) + [`migrations/0052_harden_anchor_retry_state.sql`](../migrations/0052_harden_anchor_retry_state.sql)                                                                                                             |
| `own_checkpoints` schema and v2 scope                        | [`migrations/0041_add_own_checkpoints.sql`](../migrations/0041_add_own_checkpoints.sql) + [`migrations/0042_own_checkpoints_ed25519_sig.sql`](../migrations/0042_own_checkpoints_ed25519_sig.sql) + [`migrations/0051_harden_checkpoint_identity.sql`](../migrations/0051_harden_checkpoint_identity.sql) |
| Own-checkpoint producer                                      | [`src-tauri/src/anchoring/own_checkpoint.rs`](../src-tauri/src/anchoring/own_checkpoint.rs)                                                                                                                                                                                                               |
| Anchor cron                                                  | [`src-tauri/src/anchoring/cron.rs`](../src-tauri/src/anchoring/cron.rs)                                                                                                                                                                                                                                   |
| RFC 3161 client implementation                               | [`src-tauri/src/anchoring/rfc3161.rs`](../src-tauri/src/anchoring/rfc3161.rs)                                                                                                                                                                                                                             |
| RFC 3161 TSTInfo binding verification (audit M-A1)           | [`src-tauri/src/anchoring/tstinfo.rs`](../src-tauri/src/anchoring/tstinfo.rs)                                                                                                                                                                                                                             |
| Sigstore Rekor client                                        | [`src-tauri/src/anchoring/rekor.rs`](../src-tauri/src/anchoring/rekor.rs)                                                                                                                                                                                                                                 |
| OpenTimestamps client (submit + upgrade)                     | [`src-tauri/src/anchoring/ots.rs`](../src-tauri/src/anchoring/ots.rs)                                                                                                                                                                                                                                     |
| OTS bounded Timestamp parser/merger                          | [`src-tauri/src/anchoring/ots_tree.rs`](../src-tauri/src/anchoring/ots_tree.rs) + [`src-tauri/src/anchoring/ots_format.rs`](../src-tauri/src/anchoring/ots_format.rs)                                                                                                                                     |
| OTS upgrade cron                                             | [`src-tauri/src/anchoring/upgrade_cron.rs`](../src-tauri/src/anchoring/upgrade_cron.rs)                                                                                                                                                                                                                   |
| Domain-separated v2 statement and anchor digests             | `checkpoint_signing_message_v2` / `checkpoint_anchor_hash_v2` in [`src-tauri/src/anchoring/mod.rs`](../src-tauri/src/anchoring/mod.rs)                                                                                                                                                                    |
| Admin bundle export endpoint (PR #1168)                      | `GET /api/admin/checkpoints/{id}/bundle` in [`src-tauri/src/api/checkpoint_bundle.rs`](../src-tauri/src/api/checkpoint_bundle.rs)                                                                                                                                                                         |
| Bundle schema specification                                  | [`docs/checkpoint-bundle-schema.md`](checkpoint-bundle-schema.md)                                                                                                                                                                                                                                         |
| Per-anchor receipt export                                    | `GET /anchors/{id}/receipt` returns the raw receipt with the correct Content-Type for offline verification.                                                                                                                                                                                               |
| Cross-language verifiers                                     | [`verifiers/{rust,javascript}/`](../verifiers/)                                                                                                                                                                                                                                                           |
| Standalone Groth16 verifier binary (PR #1167)                | [`verifiers/rust/src/bin/verify.rs`](../verifiers/rust/src/bin/verify.rs)                                                                                                                                                                                                                                 |
| JS `verify-checkpoint --bundle` (PR #1168)                   | [`verifiers/javascript/verify.js`](../verifiers/javascript/verify.js)                                                                                                                                                                                                                                     |
| Trusted setup ceremony script                                | [`proofs/phase2_ceremony.sh`](../proofs/phase2_ceremony.sh)                                                                                                                                                                                                                                               |
| Dev / single-contributor setup script                        | [`proofs/setup_circuits.sh`](../proofs/setup_circuits.sh)                                                                                                                                                                                                                                                 |
| Setup provenance manifest                                    | [`proofs/keys/PROVENANCE.md`](../proofs/keys/PROVENANCE.md)                                                                                                                                                                                                                                               |
| Ceremony manifest verification (audit A-2/A-3/A-4)           | [`src-tauri/src/startup/artifacts.rs`](../src-tauri/src/startup/artifacts.rs) — `apply_extra_prod_gates`, `verify_ceremony_manifests`                                                                                                                                                                                         |
| Federation checkpoint binding (audit F-1 / F-RT-1)           | [`src-tauri/src/federation/verify.rs`](../src-tauri/src/federation/verify.rs) — `verify_checkpoint_proof`                                                                                                                                                                                                 |

---

## 9. Contact points for verification

- **General verification questions / sample bundle requests:** open an
  issue in the Olympus repository.
- **Disputed proof / counterexample:** file a Security report per
  [`SECURITY.md`](../SECURITY.md). Olympus operators are bound by the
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
