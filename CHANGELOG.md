# Changelog

All notable changes to the Olympus protocol are documented in this file.

## Unreleased

### Added

- **Rotate a node's trust list with `olympus-trust` (ADR-0041 step 14).** `status`,
  `stage`, `accept` and `reconstruct` work beside a running node, on a stopped one, and
  on an external database. `accept` shows what changes for each role and needs the
  snapshot digest typed at a terminal. Production rules apply unless
  `--development-rules` is given. The node activates an accepted list itself, so there
  is no activate command; recovery files are not supported yet. Runbook:
  [Rotating the trust list](docs/guides/key-rotation.md#rotating-the-trust-list).
- **A page view for Word, Excel and PowerPoint redactions.** An `ooxml-word`
  commitment now shows its words as a page on the Redact screen: click a word, or
  switch to Draw box and drag over several, as with a PDF. The page is built from
  the committed words themselves, laid out by paragraph and cell from two new
  presentation-only fields on `POST /redaction/describe` (`block`, `section`), so
  every word on it is a committed segment; it is not the file's exact layout, and
  words that cannot be hidden are left off. The drop box on the Redact screen now
  names every type redaction takes (PDF, Office, XML, UTF-8 text) instead of only
  PDF, and its help text follows the loaded file's format. A file committed as
  whole `ooxml-part`s says plainly that none of its text can be hidden.
- **Word redaction in PDFs checks two more leaks.** An embedded font usually holds
  only the letters the document uses, so a letter that only the hidden words use would
  stay listed in it: such a redaction is now refused. Where the PDF places the text
  after a hidden word separately, the gap still shows how wide the word was:
  `POST /redaction/redact` now says so in `warnings` (`wordWidth`), and the Redact
  screen shows it with the result. The warning is a hint: justified and centred lines
  can give a width away without it.
- **Hide words in Word, Excel and PowerPoint files (`ooxml-word`).** Office
  uploads now commit one leaf per word plus one per package part, so words, cell
  values and pictures can be hidden one by one
  ([RFC draft](docs/rfcs/0000-ooxml-word-partition.md)). Hidden text reads
  `REDACTED`, and a hidden number `-9.99E+307`. The producer refuses while a
  hidden word is still readable in a stored copy elsewhere in the file, such as
  a comment, alternative text or document properties, or while the stored
  character count gives its length away; a hidden count reads `-1`. It does not
  check one-letter words, about fifty common short words such as "the" and "of",
  or other visible occurrences of the word. A file it cannot cut into
  words still commits as `ooxml-part`, and existing records are unchanged. The
  Rust, JavaScript and in-app verifiers read the new shared
  `verifiers/test_vectors/ooxml_word_vectors.json`; older verifiers refuse the
  format.
- **Notice for password-protected PDFs.** Adding an encrypted PDF on the
  commit page or the verify screen now says, before it is recorded, that it
  can be recorded and verified but not redacted, and that redacting it means
  adding an unlocked copy as a new record. Olympus does not ask for the
  password, and what it accepts is unchanged.
- **Redacted PDFs carry their own proof.** `POST /redaction/redact` takes
  `embed_proof` and appends the V5 bundle to a redacted PDF; the response says
  so in `proofEmbedded`. The desktop app always asks for it, and Verify and
  Audit a redaction check such a PDF with no separate file. The bundle can still
  be saved. The offline Rust and JavaScript verifiers still need the bundle and
  the PDF without its proof (ADR-0030 §3a).
- **SLH-DSA-only signature envelope suite (ADR-0048 step 5).** The
  ADR-0035 envelope v3 gains `slh-dsa-sha2-256s`: one hedged
  SLH-DSA-SHA2-256s leg over the v3 message, signed with
  `sign_slh_dsa_sha2_256s` and checked against a pinned key with
  `verify_slh_dsa_with_key`. The classical and hybrid entry points
  refuse it. New `pq_only` entry in
  `verifiers/test_vectors/slh_dsa_sha2_256s_vectors.json`, checked by
  the Rust, JavaScript and Python tests, plus a fuzz seed. The new variant
  is a breaking change for exhaustive Rust matches on `SignatureSuite`;
  `olympus-crypto` moves to 0.10.0.
- **SLH-DSA-only dataset headers (ADR-0048 step 5).** With the new
  `slh-dsa` feature, `olympus-manifest` signs a dataset header whose suite
  is `slh-dsa-sha2-256s` with a dedicated dataset key
  (`DatasetHeader::sign_slh_dsa`) and verifies it against the pinned key
  (`verify_slh_dsa`, `Sidecar::load_authenticated_slh_dsa`). Such a header
  carries an empty Ed25519 key id. Ed25519 and hybrid headers still verify
  as before; the CLI does not emit the new suite yet.
- **V5 redaction issuer signature (ADR-0048 step 5, part 1).**
  `olympus_crypto::redaction` (feature `redaction`) defines the V5
  payload, which is V4's layout under `OLY:REDACTION_BUNDLE:V5`, and its
  SLH-DSA-SHA2-256s issuer signature over
  `BLAKE3("OLY:REDACTION:PQ:V1" || lp(key_id) || BLAKE3(payload))`, with
  key IDs under `OLY:REDACTION:PQ:KEY:V1`. The JavaScript verifier gains
  `signingMessageV5` and `verifyRedactionV5`, and both read the new
  `verifiers/test_vectors/redaction_v5_pq_vectors.json`. Nothing produces
  or accepts V5 bundles yet.
- **Checkpoint-quorum required mode + federation wire v7
  (checkpoint-quorum PR-5, migration `0077`).** Explicit
  `off`/`evidence`/`required` modes
  (`OLYMPUS_CHECKPOINT_QUORUM_MODE`, per-shard override via
  `PATCH /admin/shards/{shard_id}/checkpoint-quorum-mode`); unset
  derives from the threshold, so the default is unchanged (evidence
  at `M >= 2`, off at 1), and invalid mode/threshold/witness
  combinations fail startup in both binaries. Required mode needs
  operator-listed witnesses (`OLYMPUS_CHECKPOINT_QUORUM_WITNESSES`
  plus the local key) and holds a consistency-anchored checkpoint as
  `quarantined_pending_witness` — not anchoring, cosigning or serving
  as latest — until its carried witness envelope is
  anchored-satisfied, with promotion on re-push, pull and gossip
  retry under the advisory lock; invalid or withheld approvals never
  become equivocation. Wire v7 carries the optional witness envelope
  (`{threshold, roster, approvals}`, roster/approval caps checked
  pre-verify) on gossip push and pull-latest under 1.25 MiB caps;
  wire v6 and older are refused by name (hard cutover, decision Q3).
  The producer attaches its stored pin and approvals, monitor rows
  label `pending_witness`, and federation status counts pending
  rows. Bundle v8 and its verifiers are unchanged.

- **Content-addressed dataset commitments (RFC-0000 draft, exact P1 core).**
  `olympus_manifest::content` implements canonicalization profiles, item
  commitments with blinded per-occurrence provenance, the partitioned hoisted
  tree, the global root, and M1/M1-open/N1/MD1 proofs. Compact proof vectors
  are published in
  `verifiers/test_vectors/dataset_compact_proof_vectors.json`. Signed headers,
  ledger commit, sidecar persistence, the CLI and non-Rust verifiers are not
  implemented. ADR-0027 dataset manifests remain the available layer.

- **ADR-0041 trust-list state machine, first runtime increment (persistence +
  reconciliation; consumers unchanged).** Builds on the already-merged
  protocol layer (`olympus_crypto::trust_list`: data model, canonical
  encoders, pinned vectors). What this increment delivers:
  - `olympus_crypto::trust_wire` (feature `trust-list-wire`): the lossless,
    versioned serde JSON **storage** shape for `TrustListSnapshotV1` and for
    signed transition files (snapshot + collected BJJ approvals). Storage
    only — the digest is always recomputed from `canonical_snapshot_body`
    over the decoded value, never from JSON bytes, and loads fail closed on
    unknown/duplicate tags, non-canonical hex, and unknown fields.
  - `olympus_crypto::trust_list::TrustResolver` (ADR §9) plus the
    snapshot-backed `trust::SnapshotTrustResolver` in the desktop crate,
    including the **continuous** decision-time max-age gate (security
    invariant 18): a stale Active snapshot fails closed on every call, not
    once at load.
  - `quorum::trust`: typed `QuorumMessage` constructors + verifiers for the
    three trust domains (`OLY:TRUST:ROTATE:V1`, `OLY:TRUST:RECOVER:V1`,
    `OLY:TRUST:GENESIS:V1`) over the shared hardened M-of-N core, with a
    regression matrix proving all five domains (SBT, checkpoint, rotation,
    recovery, genesis) are pairwise non-replayable and the two legacy
    messages are byte-unchanged.
  - Migration `0063_trust_list_transitions` (ADR §6): immutable candidate
    rows, append-only lifecycle events (`rejected`/`superseded`/`accepted`/
    `activated`), and the insert-only accepted-transitions table whose
    UNIQUE constraints are the successor-slot acquisition. All three tables
    are runtime `SELECT`+`INSERT` only in the external-PG ACL contract
    (docs/external-postgresql-roles.md; semantic-inventory digest
    regenerated 685 → 747 rows).
  - `trust::store`: stage (validating canonical encoding, invariants,
    freshness plausibility, and approvals under the **currently accepted**
    snapshot's policies — a candidate can never self-authorize), atomic
    serialised acceptance under a dedicated `pg_advisory_xact_lock` (a
    candidate that loses the successor slot gets a terminal `superseded`
    event referencing the winner; a candidate that fails validation gets a
    terminal `rejected` event carrying the typed reason but no winner —
    there isn't one; candidate rows are never mutated), precondition-gated
    activation, and
    full chain reconstruction that re-verifies digests, linkage, activation
    ordering, and every link's approval signatures on every load.
  - Startup reconciliation (`trust::reconcile`), wired into both binaries
    exactly like the ceremony-manifest gate: **no accepted genesis (every
    deployment today) → info log, legacy `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON`
    path completely unchanged**; accepted state present → the chain is
    authoritative, and failure to establish a fresh Active snapshot is
    `exit(2)` in production / `tracing::error!` + legacy path in dev. New
    env vars `OLYMPUS_TRUST_LIST_MAX_AGE_SECS` /
    `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS` are required in production only
    once accepted state exists.

  **Not delivered yet** (ADR-0041 stays Proposed; later PRs): the
  genesis/recovery/inspection CLIs — so no production database can contain
  accepted trust state yet and runtime behavior is identical to before —
  plus mid-run activation scheduling (startup-time only for now), consumer
  switchover onto the resolver (SBT scope resolution and ceremony-manifest
  verification still read the legacy issuer set), bootstrap-key removal
  after genesis, and the purpose-typed `ActiveSigners` / signer-activation
  records of ADR §10.

- **ADR-0021 Monitor API + Maximum Merge Delay policy, implemented.**
  Of ADR-0021's four CT-inspired operational controls, witness cosigning
  (ADR-0033) and gossip/equivocation detection (`federation::gossip`) were
  already implemented under later ADRs; this closes the remaining two:
  - New unauthenticated (rate-limited only) `src-tauri/src/api/monitor/`
    surface, mounted on both the loopback listener and, under the
    `federation` feature, the Tor-facing listener:
    - `GET /monitor/checkpoints` / `GET /monitor/checkpoints/latest` — recent
      / latest signed `own_checkpoints` rows for a shard (a CT
      get-sth/get-sth-history equivalent), with every field needed to
      independently recompute and check the checkpoint's BJJ/Ed25519
      signatures.
    - `GET /monitor/proof/{content_hash}` — the raw, offline-verifiable
      Poseidon ledger-snapshot inclusion witness for a committed record (a
      get-proof-by-hash equivalent), reusing the exact parse/lookup
      `POST /ingest/proofs/verify` already used server-side (factored into
      the new `api::ingest::snapshot_evidence`) so the two endpoints can
      never disagree about what a stored witness means.
    - `GET /monitor/mmd/{content_hash}` — Maximum Merge Delay status: how
      long after ingest a record's first covering signed checkpoint
      appeared (or has been waiting, if none yet), classified against the
      new `OLYMPUS_MMD_SECONDS` policy (default 24h,
      `src-tauri/src/mmd.rs`) as `covered_within_policy` /
      `covered_late_breach` / `pending_within_policy` / `pending_breach`.
      The covering checkpoint half of this is signed and independently
      verifiable; the ingest-timestamp half (`ingest_records.ts`) is an
      unsigned server column, so the endpoint is a server-reported policy
      classification and audit signal, not a non-repudiable proof — see the
      module doc comment and ADR-0021 for the full reasoning.
  - **Known, documented limitation**: the proof/MMD endpoints serve
    inclusion witnesses against the Poseidon ledger-snapshot tree (the tree
    `own_checkpoints` actually signs), not the separate BLAKE3 CD-HS-ST
    parser-bound SMT ADR-0003/0004/0005 describe as the canonical per-leaf
    commitment — nothing in this codebase signs that tree's root today. See
    ADR-0021's "Known limitation" section.
  - `docs/adr/ADR-0021-smt-with-ct-operational-hardening.md` updated from
    "Proposed (scaffold)" to "Accepted; implemented", cross-linking
    ADR-0032/ADR-0033 and the federation gossip module for the two pieces
    that were already done.
- **Redaction blind-secret rotation registry (key-rotation series, part 4.6).**
  Follow-up to making `OLYMPUS_REDACTION_BLIND_SECRET` mandatory-and-independent
  in production: rotating that secret (accidentally or otherwise) previously had
  no error and no record — every previously-redacted object's blinding just
  became silently unreproducible. `bootstrap::ensure_redaction_blind_secret_fingerprint`
  now records a domain-separated BLAKE3 **fingerprint** of the resolved secret
  (never the secret itself) in `account_signing_keys`
  (`purpose = 'redaction_blind_secret'`, migration 0059) at startup, mirroring
  the ingest-signing-key registry's supersession shape. Unlike that registry, a
  fingerprint change is refused by default — the mismatched secret is discarded
  (object-redaction ingest/issue then fail closed with 503) unless the operator
  opts in with the new `OLYMPUS_BLIND_SECRET_ROTATION=confirm`, mirroring
  `OLYMPUS_AUTHORITY_ROTATION`'s anti-accidental-swap posture. Production-only
  (gated on `OLYMPUS_ENV=production` and a DB pool). See
  `docs/key-rotation.md`'s "Avoid rotating `OLYMPUS_REDACTION_BLIND_SECRET`"
  section for the full procedure.
- **ADR-0037 object redaction selection/staging/commit flow, implemented.**
  The three-step `get_page_objects` / `stage_redaction` / `commit_redaction`
  flow the ADR specified is now live over HTTP for the two PDF object
  commitment formats (`pdf-object`, `pdf-xref-stream`):
  - `POST /redaction/page-objects` — selectable objects on one page in
    ADR-0037's normalized coordinate contract (bottom-left origin,
    `/Rotate` applied, zero-based `page_num`, every rect finite and
    clipped to the page extent). New `crate::zk::pdf_page_objects`.
  - `POST /redaction/stage` — canonicalizes a proposed selection against
    the live manifest and computes backend-derived, severity-bearing
    warnings (new `crate::zk::pdf_redaction_warnings`): `SharedXObject`
    and `SharedStream` (an XObject or content stream referenced from more
    than one page/form) as `Warning`, and `AnnotationAppearanceStream` (an
    annotation selected without its `/AP` appearance stream) as
    `Blocking`. `AmbiguousTextSpan` stays UI-surfaced/Info-only by design —
    it names a frontend click ambiguity, not a backend-observable object
    relationship. Wires the previously-dead-code `RedactionStagingTable`
    (in-memory, 15-minute TTL, already present for a prior PR) to HTTP.
  - `POST /redaction/commit` — re-validates the staging entry against the
    *live* manifest (drift, expiry, warning-digest, blocking severity) and
    produces the redacted artifact + V3 bundle via the same
    `perform_redaction` core `POST /redaction/redact` uses, so both paths
    are byte-identical for the same selection.

  OOXML and text-line commitments are unaffected — they redact directly via
  `POST /redaction/redact` (there is no per-page object geometry to stage
  against for those formats).

- **Historical redaction/ingest issuer keys (key-rotation series, part 4.5).**
  `GET /redaction/issuer-key` now serves every Ed25519 signing key this
  instance has successfully _registered_, not just the live one. Every
  resolved ingest signing key is recorded in `account_signing_keys`
  (`purpose = 'ingest_signing'`, migration 0057) by the new
  `bootstrap::ensure_ingest_signing_key`, called automatically at startup —
  no operator confirmation step, since the ingest key was never protected
  against accidental swap. The response's new `history` array (additive;
  existing `ed25519PubkeyHex` field unchanged) lists each registered key
  with its active window, closing the gap `docs/key-rotation.md` previously
  documented as unresolved. Registration is logged-and-non-fatal on
  failure, so `history` is not a guaranteed-complete record — even the
  current key can be absent if its own startup registration hit a
  transient error; callers must treat a gap as "unknown," never as proof a
  key wasn't active. Each bundle's own embedded `signer_pubkey` remains the
  actual trust anchor `bundle_v3::verify` checks — the registry is a
  discovery aid for verifiers who only have the live endpoint.
- **ADR-0043: local secret storage and recovery (research/design).**
  Records the survey and proposed posture for where node-local key material
  physically lives: OS-keychain-first (keyring v4 binary entries) with an
  Argon2id + XChaCha20-Poly1305 encrypted-blob fallback that doubles as the
  escrow/recovery artifact, TPM 2.0 / Secure Enclave / WebAuthn-PRF as an
  explicit future hardening tier, and a complete migration inventory of every
  call site touching raw secret bytes (the V6-audit zeroize gaps). Design
  note only — no storage code or `AppState`/signing-path changes.

- **Signed timestamps make validity windows evaluate at signing time
  (key-rotation series, part 6).** Two artifacts previously carried
  timestamps their signatures did not cover, forcing trust-window checks to
  wall-clock now and making the signing keys effectively unretirable:
  - _Ceremony manifests_: schema version 3 folds `created_unix` into the
    coordinator-signed digest (`OLY:CEREMONY:MANIFEST:V3`), and
    `verify_coordinator_signature` window-checks the coordinator's
    trusted-issuer entry at that authenticated creation time (with a one-day
    forward-skew bound rejecting future-dated manifests). A retired
    coordinator key keeps vouching for manifests it signed while valid.
    Contributor-allowlist windows follow the same version-dependent time
    base. Legacy v1/v2 manifests keep the wall-clock-now check, since their
    `created_unix` is attacker-editable; `generate_manifest` now emits v3.
  - _Record snapshots_: the ingest snapshot signature now folds a
    `signed_at` timestamp into a V2 signing digest (`OLY_SNP2` Poseidon
    domain, disjoint from the legacy `OLY_SNAP`), stored in the
    `snapshot_sig` JSON without any schema migration.
    `POST /ingest/proofs/verify` accepts a `checkpoint_authority` issuer
    only if its validity window covers the authenticated signing time, so
    retired-key snapshot verification now actually enforces the window it
    was designed around (resolves the deferral recorded on #1608).
    Historical rows without `signed_at` verify via the V1 digest with the
    pre-existing no-window behavior — stripping or editing a V2 row's
    timestamp breaks its signature rather than downgrading it.

### Fixed

- **Word boxes in PDFs that store font arrays separately.** The Redact screen drew the
  boxes of words in the wrong place, or none, when a PDF keeps a font's widths or its
  descendant font in an array object of its own, as Word does. What a click hides was
  and is decided by the committed words, not by the box. A crafted width
  list that repeats the same codes can no longer keep the page preview busy.
- **Crafted PDFs could stall a word redaction.** Before hiding words in a PDF, Olympus
  looks for places that would still show them. Small files could make that take most of
  a minute, or hundreds of megabytes of memory: thousands of pages that share one text,
  font list or encoding, or a letter defined as a very long text. Shared parts are now
  read once, and a document that still needs too much work is refused with that reason.
  Results for other documents are unchanged. XML and Office files share the limit on
  the search itself.

### Removed

- **Verifiers stop accepting the Ed25519-signed V4 redaction bundle.** The
  producer has minted only V5 bundles since ADR-0048 step 5, so no current
  bundle is affected. The offline Rust verifier drops `BundleVersion`, the
  Ed25519 `verify_bundle` and `Bundle::signature_hex`; `verify_bundle_v5` is
  now `verify_bundle`, and the crate no longer depends on `ed25519-dalek`. The
  JavaScript reference and the in-app auditor refuse a bundle stating
  `"version": 4`, and `verifyRedactionBundle` no longer takes an Ed25519 key.
  The desktop's `api::redaction::bundle_v4` module becomes `table`, which
  builds the unsigned segment table a V5 bundle signs. The four format
  fixtures (`redaction_formats_vectors.json`,
  `redaction_textrun_vectors.json`, `xml_word_vectors.json`,
  `ooxml_word_vectors.json`, each formerly `*_v4_vectors.json`) now hold
  unsigned tables, and `redaction_v5_bundle_vectors.json` signs the same
  tables, byte for byte unchanged. The `OLY:REDACTION:TABLE:V4` tag stays,
  because every V5 bundle signs it. `olympus-crypto` 0.16.0 removes the
  last V4 bundle encoder.

- **Baby Jubjub, Pedersen and Poseidon (ADR-0048 step 8).** The vendored
  `light-poseidon` and `babyjubjub-permissive` crates are deleted.
  `olympus-crypto` 0.11.0 drops the `poseidon`, `snapshot` and `redaction`
  features with their `poseidon`, `ledger_snapshot` and `redaction` (V3)
  modules; the retired domain constants stay pinned. CI loses the
  light-poseidon provenance and seed jobs, and the V3 redaction, snapshot,
  xml-word, text-run, checkpoint-quorum and Baby Jubjub EdDSA vector files
  are deleted with the Poseidon and Pedersen blocks of `vectors.json`.

- **Format-1 (Baby Jubjub) trust lists (ADR-0041 amendment 1, A1.7).**
  `olympus-crypto` 0.9.0 drops `trust_list::TrustPubKey`,
  `TrustListSnapshotV1`, the `OLY:TRUST:*:V1` domains and their message and
  digest functions, the `TrustResolver` trait and the `trust_wire` module;
  the `_v2` functions and `trust_wire_v2` remain. The desktop drops the
  Baby Jubjub trust quorum (`quorum::trust`). A stored format-1 snapshot is
  already refused at startup. `GET /monitor/checkpoint-authorities` keeps
  its `{x, y}` key shape.

- **Groth16 database columns (ADR-0045, step 7).** Migration
  `0065_drop_groth16_columns.sql` drops `own_checkpoints` and
  `peer_checkpoints` `groth16_proof` / `public_signals`, `key_credentials`
  `quorum_proof` / `quorum_proof_signals` and `ingest_records.zk_bundle`,
  none of which had been written since the earlier steps. Any proof data in
  rows from before ADR-0045 is discarded. `peer_checkpoints_current_identity_check`
  is recreated without its clauses on the dropped columns. The credential
  `quorum` view loses `has_proof`, which had reported `false` for every row
  since the quorum circuit's removal.

- **The OpenAI Build Week judge demo.** The submission window closed on
  13 July 2026. Removed: `.github/workflows/build-week-demo.yml`,
  `src-tauri/src/bin/olympus_smt_demo.rs` and its `[[bin]]` entry,
  `docs/JUDGES.md` and `releases/README.md`. The workflow ran on every pull
  request touching `src-tauri/src/smt/**`,
  `src-tauri/src/zk/canonicalization.rs` or the `olympus-crypto`
  canonicalization and SMT sources, so a past event's binary was costing three
  cross-platform builds per matching pull request. What it exercised stays
  covered: the transaction-bound SMT backend by `src-tauri`'s SMT and
  `api_*_db` tests, and fixed-image zkVM receipt verification by
  `src-tauri/src/zk/canonicalization.rs` and
  `verifiers/rust/src/canonicalization.rs`, which both verify the committed
  `proofs/zkvm/canonicalization/receipt-fixture.json` (kept — the demo was
  one consumer, not its owner). The already-published judge-demo v3 GitHub
  release is left in place, simply no longer rebuilt or documented;
  `docs/DEMO.md` is now the only evaluation path and no longer offers a
  prebuilt binary. The submission documents were archived separately in
  `docs/archive/build-week-2026/`.
- **The `federation_quorum` Groth16 circuit and its `quorum-circuit` feature
  (ADR-0045, step 1).** The circuit never had a trusted setup, its vkey was a
  gitignored placeholder, and nothing read the proofs it could produce; the
  explicit BJJ signature set in `crate::quorum` was already the authoritative
  quorum check and is unchanged. Removed: the circuit, its manifest, the Rust
  witness/prover/verifier, `Circuit::FederationQuorum`, the
  `FEDERATION_QUORUM_N` signer-slot cap (it only bounded the circuit), the
  witness-level JS tests and fixtures, and their CI, mutation-testing, audit
  Docker and setup-script wiring. Issuance no longer writes
  `key_credentials.quorum_proof` / `quorum_proof_signals`; the columns stay
  until ADR-0045's final column-drop migration, so `has_proof` in credential
  responses now reports `false` for new rows. The other three circuits and
  their ceremony artifacts are untouched.
- **The `non_existence` Groth16 circuit (ADR-0045, step 2).** Its root was
  caller-supplied and bound to no signed checkpoint, so `/zk/prove` and
  `/zk/verify` already refused it with `501` (OLY-H2). Both now answer
  `410 Gone` and point to `GET /monitor/proof/blake3/absence`, which proves
  absence against the signed ADR-0044 shard root. Removed: the circuit, its
  committed vkey and manifest, the Rust witness, `prove_non_existence`,
  `non_existence_verifier`, `Circuit::NonExistence`, their tests, and the
  CI, release, preview, mutation-testing and setup-script entries. The UI's
  `ZkCircuit` type now names only `document_existence`, so an old
  `non_existence` bundle is rejected as an unknown circuit. The BLAKE3
  SMT's own non-membership proofs are a separate feature and are unchanged.
- **redaction: prune the rejected rasterized-tile subsystem (ADR-0023/0024).**
  Removed the parked `tile_redaction_validity` circuit and its entire dead
  pipeline now that ADR-0025 (PDF object-level) is the accepted redaction
  design: the `redaction_tile` / `redaction_import` / `redaction_issue` Rust
  modules, the `redaction-import` / `redaction-pdf` Cargo features and their
  `image` / `pdfium-render` dependencies, the Rust + JavaScript tile-verifier
  legs and `tile_redaction_vectors.json`, the `TILE_REDACTION_*` circuit
  parameters, and the now-unused `REDACTION_TILE_PREFIX` /
  `REDACTION_BUNDLE_PREFIX` domain constants in `olympus-crypto`. `proofs/`
  now contains exactly the five active circuits. The rejected ADRs are kept as
  historical record; recover the code from git history (PRs #1217/#1218/#1220)
  if the direction is ever revived.

### Changed

- **`olympus-crypto` 0.16.0 has one redaction module (breaking).**
  `redaction_v4` and `redaction_v5` become one `redaction` module behind one
  `redaction` feature (formerly `redaction-v4` and `redaction-v5`). Item names
  and every byte tag are unchanged, including `OLY:REDACTION:TABLE:V4` and the
  `_v5` signing functions, because the tags are what the signatures bind. The
  Ed25519 V4 bundle encoder `signing_message_v4` is removed; its payload
  domain stays pinned as `REDACTION_BUNDLE_V4_PREFIX` so nothing reuses it.
  The shared vectors `redaction_v4_vectors.json` are now
  `redaction_commitment_vectors.json`, without the retired V4 payload, and
  the JavaScript reference module `redaction_v4.js` is now
  `redaction_commitment.js`. The version bump rebuilds the canonicalization
  guest, whose image ID moves from `687503ef…9b31` to
  `f49ce4df57997d9b0e3de700b7327e91648d0f32a7b272d4a920bdd6bb9e828e`;
  receipts for the old image must be re-proven. See ADR-0040.
- **Two `olympus-crypto` modules lose their version suffix (breaking).**
  `trust_wire_v2` is now `trust_wire` and `persistence_challenge_v2` is now
  `persistence_challenge` (`olympus-crypto` 0.15.0). The types, functions,
  domain tags and wire bytes are unchanged. The version bump rebuilds the
  canonicalization guest, whose image ID moves from `055138b1…1d9f` to
  `687503efb6508f3f08e841e2536eff6e99826949d851ef0cb36b6de39aa89b31`;
  receipts for the old image must be re-proven. See ADR-0040.
- **Rust SMT proof verification requires an expected root (breaking).**
  `olympus_crypto::smt::verify_existence_proof`, `verify_nonexistence_proof`
  and `verify_proof` (`olympus-crypto` 0.14.0) take `&[u8; 32]` instead of
  `Option<&[u8; 32]>`, so a proof can no longer be checked against its own
  `root_hash` by passing `None`. Pass a root authenticated independently of
  the proof. Hashes, proof formats and the shard-root functions are
  unchanged. The version bump rebuilds the canonicalization guest, whose
  image ID moves from `2a3aeef5…b510` to
  `72ef729b4ab63285a7175b9983b26370480e385569f31d6f09dce2b0628313c0`;
  receipts for the old image must be re-proven. See ADR-0040.
- **JS/Python SMT verifiers require a caller-pinned expected root
  (breaking).** `verifySmtInclusion`/`verifySmtNonInclusion`
  (`@olympus/verifier` 0.9.0) now take a required `expectedRoot` (32-byte
  `Uint8Array` or 64-character hex string), and Python
  `smt.verify_existence`/`verify_nonexistence` (`olympus-manifest`
  0.10.0) take a required positional `expected_root` of exactly 32
  `bytes`. A missing/malformed anchor, or a proof `root_hash` that does
  not equal it, fails closed — proofs are no longer checked against their
  own root alone (self-anchoring). Callers must pin a root they
  authenticated independently of the proof (e.g. a checkpoint/manifest
  root). No wire-format or hash change; existing proofs verify unchanged
  once the pinned root is supplied.
- **The canonicalization guest moved to RISC Zero 3.1.0; its image ID
  changed.** The guest now pins `risc0-zkvm = "=3.1.0"` like the verifiers,
  and is built by `cargo-risczero 3.1.0` in the digest-pinned
  `risc0-guest-builder:r0.1.97.0` image (RISC Zero Rust 1.97.0). The accepted
  image ID moved from `ab7f2f33…8e9d` to
  `c39a8c6b111516cd3a8f9fbd4252393090166005596b4715ee7eb906b1ec6f30`, so a
  receipt for the old guest is rejected even if it was proven with 3.1.0 and
  must be re-proven against the new one; there is no path that accepts both.
  The 96-byte `OLYCAN01` journal, the claim `version` (`1`), the commitments,
  and every Groth16 artifact are unchanged. The receipt fixture and cycle
  baseline were regenerated. The newer toolchain also met ruint 1.20's MSRV,
  so the guest lockfile moved to ruint 1.21.1 and the guest-only
  `RUSTSEC-2026-0220` audit exception was removed. See ADR-0040.
- **Canonicalization receipts must be re-proven under RISC Zero 3.1.0;
  3.0.x proofs are rejected.** The desktop verifier, the offline Rust verifier,
  and the host-side prover tools now pin `risc0-zkvm = "=3.1.0"`
  (`risc0-circuit-recursion` 4.1.0), because RISC Zero yanked every earlier 3.x
  and 4.x release of those crates and stopped serving the recursion-circuit
  artifacts the 4.0.x build scripts downloaded. 4.1.0 ships a different recursion circuit, so the
  allowed control root moved (`a54dc85a…` → `e6feef13…`) and the succinct
  verifier parameters digest moved with it (`ece5e9b8…` → `f57f355f…`). RISC
  Zero binds that digest into verification, so a receipt proven under 3.0.x
  fails with `receipt was produced for a version of the verifier with
  parameters digest ece5e9b8…; expected f57f355f…` and its holder has to
  re-prove from retained source bytes. Olympus persists neither the source nor
  the receipt (`canonicalizationReceipt` is a request payload,
  `src-tauri/src/api/zk/mod.rs`), so there is no data migration and no stored
  artifact to invalidate. There is deliberately no dual-root path: accepting
  both control roots would let the receipt's own metadata select a trust
  configuration and would let an old-circuit proof satisfy a statement whose
  verifier was moved off a yanked release. That change kept the guest on 3.0.5,
  so its image ID, the 96-byte `OLYCAN01` journal, and the fixed-width claim
  were unchanged and only the receipt bytes were re-proven; the guest moved
  separately afterwards (previous entry). A prover and a verifier on
  opposite sides of this change do not interoperate, so they must be upgraded
  together, and rollback is not available while the old artifacts stay yanked.
  Both verifiers pin the expected parameters digest in a regression test, so a
  future `risc0-zkvm` bump fails CI rather than silently changing which
  receipts are accepted. See ADR-0040.
- **OpenTimestamps receipts are only marked verified against pinned Bitcoin
  headers.** The upgrade cron previously recorded a calendar's claimed block
  height and Merkle root with `bitcoin_attestation_verified=false` and
  `verified_at=NULL`, because a calendar's word is not evidence. The new
  `anchoring::ots_bitcoin` module closes that gap: operators pin a Bitcoin
  mainnet block-header manifest via `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS`,
  exported from a fully validating Bitcoin Core node. Each entry is validated
  on load — 80-byte header, double-SHA256 matching the pinned display hash,
  `nBits` decoded with negative/zero/over-limit rejection, and the header's own
  proof of work checked against the mainnet target. An upgrade is persisted
  only when the OTS terminal message equals that header's raw Merkle-root
  field, and the successor row then carries `bitcoin_attestation_verified`,
  `bitcoin_block_hash`, `bitcoin_block_time`, `bitcoin_header_manifest_digest`,
  and a non-NULL `verified_at`. Without a configured manifest the upgrade cron
  refuses to start rather than marking receipts verified, so this is a
  fail-closed change: existing deployments keep producing pending OTS receipts
  until an operator pins headers. See `docs/court-evidence.md` §1.1.
- **Baby Jubjub secret-key and signing hardening.** EdDSA signing now keeps
  private-key-derived scalars in fixed-width, zeroizing values and uses a
  fixed-schedule scalar-multiplication path. The unpublished internal
  `babyjubjub-permissive::PrivateKey` API intentionally no longer implements
  `Clone` and no longer exposes `PrivateKey::scalar()`; callers should use
  `public()` / `sign()` and borrow `raw()` only at the key-persistence
  boundary. Key, public-key, signature, and wire encodings are unchanged.
- **Canonicalization claims now compose a fixed-image RISC Zero receipt with
  Groth16 inclusion (ADR-0040).** The live
  `unified_canonicalization_inclusion_root` protocol proves execution of the
  shared Rust JCS/NFC/decimal canonicalizer, binds its authenticated one-section
  journal and the expected `sourceCommitment` to the existing Groth16
  structured commitment, and then verifies Merkle/SMT inclusion. The raw
  Groth16 statement is exposed as `unified_section_commitment_inclusion_root`.
  `unified_canonicalization_inclusion_root_sign` remains only as the historical
  artifact stem; API requests using that identifier return 410 Gone because
  the R1CS proves neither canonicalization nor a checkpoint signature. Receipt
  verification pins the guest ELF/image ID and rejects development-mode, fake,
  or non-succinct receipts. The existing Circom R1CS, proving/verification
  keys, and ceremony manifests are unchanged, so this composition requires no
  new Groth16 ceremony.
- **redaction: replace the 16-chunk byte scheme with PDF object-level
  commitment (ADR-0025).** A PDF is now committed as one Poseidon leaf per
  indirect object (`leaf = Poseidon(Poseidon(POSEIDON_DOMAIN_LEAF,
blake3_mod_p("OLY:REDACTION:OBJ:V1" || lp(obj_id) || obj_bytes)), 0)`) instead
  of 16 length-proportional raw-byte chunks. Redaction zero-fills selected
  objects in place (file length and all byte offsets preserved), so non-redacted
  objects are byte-identical and their leaves survive a real redaction — the
  property the chunk scheme could not provide. Circuit **parameters** changed
  (`REDACTION_MAX_LEAVES 16 → 1024`, `REDACTION_MERKLE_DEPTH 4 → 10`) and the
  inclusion check changed from per-leaf Merkle proofs to a **single flat fold**
  (recompute the root once from all leaves; ~1M vs ~5.4M constraints). The
  `redaction_validity` **public-signal surface is unchanged**, so
  `document_existence` / `non_existence` /
  `unified_canonicalization` need **no new ceremony** — only the redaction
  circuit's vkey is regenerated (rerun `setup_circuits.sh`) and a fresh Phase-2
  contribution is required for it before v1.0. Measured (native circom 2.2.3):
  the flat fold is **982,946 constraints with `--O2`** (0 linear), under 2²⁰, so
  it **fits the existing power-20 ptau** — `setup_circuits.sh` compiles this
  circuit with `--O2` (only it) and keeps `REQUIRED_POWER=20`. (Default
  optimization is ~2.13M → power-22.) Use native circom; the circom2 WASM build
  can't write this circuit's R1CS.
  New `src-tauri/src/zk/pdf_objects.rs`; `chunk.rs` is deprecated and
  retained for existing sealed records. Supersedes the rejected ADR-0023/0024.

- **ADR-0005: structured leaf prefix + shard-id binding** (breaking) — the leaf
  preimage is now a structured binary header followed by a count-framed body:
  `BLAKE3( u8(0x01) | "OLY" | u8(0x01) | u8(0x01) | lp(shard_id) | u8(0x05) | lp(key) | value_hash | lp(parser_id) | lp(cpv) | lp(model_hash) )`.
  This replaces the legacy `OLY:LEAF:V1|` ASCII tag and `|` separators, binds the
  full `shard_id` into the leaf domain prefix (previously only the 64-bit key
  prefix), and adds the `0x05` body-field count for shape domain-separation.
  `smt_leaves` gains a `shard_id TEXT NOT NULL` column (migration `0037`). See
  `docs/adr/0005-structured-leaf-prefix-shard-binding.md`.
- **ADR-0004: model-hash binding in the leaf hash** — `olympus_crypto::leaf_hash`
  binds `model_hash` as a length-prefixed provenance field alongside `parser_id`
  and `canonical_parser_version` (ADR-0003). `smt_leaves` gains a `model_hash`
  column (migration `0036`). Required non-empty. See
  `docs/adr/0004-model-hash-leaf-domain-separator.md`.
- These are **breaking** hash changes (the global root moves): the in-memory and
  persistent SMTs, both offline verifiers (`verifiers/rust`,
  `verifiers/javascript`), the `smt_leaves` schema, and all SSMF golden vectors
  were updated in lockstep. The canonical signature is now
  `leaf_hash(shard_id, key, value_hash, parser_id, canonical_parser_version, model_hash)`.

### Added

- **Role-separated trusted issuers (ADR-0041 subset).** Every trusted-issuer
  entry now carries a set of `olympus-crypto` `trust_list::TrustRole` grants,
  and each verification site filters the shared set to the role it needs:
  ceremony-manifest coordinator signatures require `ceremony_coordinator`,
  SBT scope resolution and `POST /credentials/{id}/verify` require
  `credential_authority`, and proof-bundle snapshot verification requires
  `checkpoint_authority`. `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` entries accept an
  optional `"roles"` array of ADR-0041 wire tags (an entry naming an unknown
  tag is dropped with a warning, fail closed), so e.g. a ceremony-coordinator
  key can be listed without implicitly becoming a trusted SBT issuer.
  Back-compat: an absent or empty `"roles"` array grants all roles, and the
  bootstrap primary and authority-registry rows always carry all roles, so
  existing deployments behave identically. This is the trust-list module's
  first runtime consumer; full ADR-0041 snapshots/rotation remain future
  work. See `docs/key-rotation.md`.
- **BJJ authority-key registry + in-band rotation (migration 0056).** The
  authority row in `account_signing_keys` becomes a supersession
  chain (identity columns immutable; one-shot lifecycle stamps on the
  predecessor, the user signing-key pattern): `valid_from`/`valid_until`
  windows, a partial unique index enforcing
  at most one active authority, and `bootstrap::rotate_authority` performing
  the revoke-and-insert supersession when the operator restarts with a new
  `OLYMPUS_BJJ_AUTHORITY_KEY` plus the explicit
  `OLYMPUS_AUTHORITY_ROTATION=confirm` opt-in (a mismatched env key without
  the flag refuses startup, preserving the anti-accidental-swap guard). The
  trusted-issuer set now unions the registry
  (`load_trusted_issuers_with_registry`): retired keys stay trusted for
  exactly their recorded window, so historical credentials keep verifying
  with no hand-crafted `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` entries — the env
  var remains as an operator override (e.g. bounding a compromised key
  earlier). An env-supplied key with no registry row now also creates one at
  first boot. See `docs/key-rotation.md`.
- **SBT credential expiry (signed, optional).** `POST /credentials` accepts
  `expires_at` (unix seconds, strictly future); the value is embedded into the
  JCS-canonicalized `details` object before `commit_id` is computed, so it is
  covered by the issuer's BJJ signature and cannot be extended by a database
  write. Enforcement: the SBT scope resolver grants nothing for an expired
  credential, and `POST /credentials/{id}/verify` reports a new `expired`
  diagnostic folded into the authoritative `valid` verdict. Credentials
  without the key never expire (all pre-existing rows are unaffected).
  Rejected with `commit: true` (a committed expiry would be unenforceable);
  malformed `details.expires_at` values are rejected at issuance and fail
  closed as expired at enforcement.
- **Live parser-provenance commits** — `POST /ingest/files` now also commits each
  new record into the parser-bound BLAKE3 SMT (`commit_to_parser_smt`), stamped
  with the resolved provenance triple. This is the first runtime consumer of the
  ADR-0003/0004 leaf binding; it is soft / non-fatal and parallel to the primary
  Poseidon snapshot tree.
- **Ingest provenance configuration** (`src-tauri/src/ingest_provenance.rs`) —
  resolves `OLYMPUS_INGEST_PARSER_ID` (default `fallback@1.0.0`),
  `INGEST_PARSER_CANONICAL_VERSION` (default `v1`, the ADR-0003 variable), and
  `OLYMPUS_INGEST_MODEL_HASH` (default `none`); blank values fall back to defaults
  so the triple is always non-empty.

### Fixed

- The offline Rust verifier now loads the SMT conformance vectors directly from
  `verifiers/test_vectors/vectors.json` (matching the JS verifier) instead of
  ~1500 lines of copy-pasted constants; regenerate via
  `cargo run -p olympus-crypto --example gen_ssmf_vectors --features smt`.
- Corrected stale `protocol/*.py` references in the verifier sources and the
  vectors.json description (the Python reference was retired in v0.9.0;
  `olympus_crypto` is now the sole canonical source).

## v0.9.1 — 2026-05-22

### Added

- **SBT-driven scope resolver** (#949) — `AuthenticatedKey` extractor in
  `src-tauri/src/api/middleware/auth.rs` now unions the legacy
  `api_keys.scopes` column with scopes derived from active SBTs the holder
  owns (joined via `holder_key = "bjj:{x}:{y}"`). Mapping is hardcoded and
  fail-closed; unknown `credential_type` values grant nothing.
- **Native Olympus-signed Soulbound Tokens** (#942) — `src-tauri/src/api/credentials.rs`
  exposes `POST /credentials`, `GET /credentials/{id}`, `GET /credentials`,
  `POST /credentials/{id}/revoke`, `POST /credentials/{id}/verify`. Every
  row is BJJ-EdDSA-signed by the federation authority key at issue time
  (and again at revocation time) so verifiers don't need a network round-trip
  back to the node. See `docs/sbt-deployment.md`.
- **Unified API key ↔ Baby Jubjub identity** (#945) — `derive_api_key_from_bjj`
  computes `api_key = "oly_" || hex(BLAKE3("OLY:APIKEY:V1" || bjj_priv))`,
  so a holder has one master secret and the API key is a one-way derivation
  of it. Migration `0028_api_keys_bjj_pubkey.sql` adds `api_keys.bjj_pubkey_x/y`.
- **In-app admin Users page** (#939) — `src-tauri/src/api/admin_users.rs`
  exposes `/admin/users/*` for minting keys, editing scopes, and promoting
  roles from the desktop UI.
- **One-shot bootstrap-keys modal** (#940) — `InitialSecretsModal.tsx`
  surfaces the freshly-generated API key + BJJ private key on first launch
  via the `take_initial_secrets` IPC command.
- **UX perf + papercut batch** (#941, #943) — SkylineBackdrop rAF +
  drop-shadow optimisations, GlitchMentor reduced-motion respect, typed
  `ApiError`, ScopeBanner, drag-drop hint, BootProgress overlay, native file
  picker, modal copy-gate, production startup screen, WhoAmI chip.
- **External anchoring of checkpoints to three independent third-party
  services** so existence of a signed root at time T is verifiable
  without trusting any Olympus operator:
  - `src-tauri/src/anchoring/rfc3161.rs` — RFC 3161 TSA client (hand-rolled
    minimal DER encoder for `TimeStampReq`; receipt blob stored verbatim
    for offline verification via `openssl ts`).
  - `src-tauri/src/anchoring/rekor.rs` — Sigstore Rekor `hashedrekord/v0.0.1`
    client; signs the anchored hash with the operator's Ed25519 key
    (`OLYMPUS_ANCHOR_SIGN_KEY` or `OLYMPUS_INGEST_SIGNING_KEY`) and POSTs
    to `/api/v1/log/entries`.
  - `src-tauri/src/anchoring/ots.rs` — OpenTimestamps calendar client;
    `try_upgrade` re-fetches the receipt once the Bitcoin commit settles
    so the final proof is verifiable against the public Bitcoin chain.
- **`anchor_receipts` table** (migration `0026_add_anchor_receipts.sql`):
  append-only store keyed by `(anchored_hash, anchor_kind)`, optional
  FK to a federation `checkpoint_id`, JSON metadata column for
  anchor-specific structured fields.
- **HTTP routes** for inspecting receipts (scope `read`/`verify`/`admin`):
  - `GET  /anchors` — paginated list (newest first; optional
    `?checkpoint_id=<uuid>` filter).
  - `GET  /anchors/{id}` — JSON metadata + base64 receipt.
  - `GET  /anchors/{id}/receipt` — raw receipt bytes with anchor-specific
    `Content-Type` (e.g. `application/timestamp-reply` for RFC 3161) so
    `openssl ts -verify` / `rekor-cli` / `ots verify` consume directly.
- **`checkpoint_anchor_hash`** — domain-separated BLAKE3 digest binding a
  receipt to the full signed-state tuple
  (`OLY:CHECKPOINT_ANCHOR:V1 | ledger_root | tree_size | timestamp | authority | sig`),
  not the raw `ledger_root` (which by itself isn't unique across no-op
  checkpoints).
- **`docs/court-evidence.md`** — expert-witness packet: the cryptographic
  primitives, their admissibility under Daubert, and the minimal command
  sequences for an opposing-party expert to verify a bundle on their own
  hardware using only `b3sum`, `openssl ts`, `rekor-cli`, and `ots verify`.

### Fixed

- **TIMESTAMPTZ decode mismatch in admin Users** (#944) — `UserKeyRow` in
  `src-tauri/src/api/admin_users.rs` was decoding `users.created_at` as
  `chrono::NaiveDateTime` against a `TIMESTAMPTZ` column, causing
  `GET /admin/users` to 500 with a valid admin key. Fixed by switching to
  `chrono::DateTime<chrono::Utc>`.

### CI

- **CodeQL re-enabled** (#947) — `.github/workflows/codeql.yml` restores
  CodeQL security analysis targeting JavaScript/TypeScript with the
  `security-extended,security-and-quality` query suites. Weekly cron plus
  push/PR to `main`. (Rust CodeQL deferred — manual build mode against
  arkworks + Tauri is too slow for per-PR runs; `cargo-audit` and the
  `supply-chain` job already cover Rust CVEs.)
- **CodeRabbit auth + atomicity fixes** — security/auth/atomicity/validation
  corrections from CodeRabbit review on `feat/zk-http-routes-v2`.

### Documentation

- **`docs/session-report-2026-05-22.md`** (#946) — PR map, design
  directions surfaced during the session (SBT-driven scope resolution,
  burn-on-grant lifecycle, "all can sign in & verify"), and the
  next-session work order.
- **`CLAUDE.md`, `docs/architecture.md`, `docs/development.md`,
  `docs/quickstart.md`** — rewritten to reflect the Tauri-only / Rust-only
  reality. Python and Go retirements documented.

### Configuration

- `OLYMPUS_ANCHOR_RFC3161_URL` — RFC 3161 TSA endpoint (e.g.
  `https://freetsa.org/tsr`).
- `OLYMPUS_ANCHOR_REKOR_URL` — Rekor instance (e.g.
  `https://rekor.sigstore.dev`).
- `OLYMPUS_ANCHOR_OTS_CALENDARS` — comma-separated OTS calendar URLs.
- `OLYMPUS_ANCHOR_SIGN_KEY` — Ed25519 key for Rekor submission (32-byte
  hex; falls back to `OLYMPUS_INGEST_SIGNING_KEY`).
- All four are optional; with none set, anchoring is fully disabled.

### Fixed

- **Unified ZK circuit T3001** —
  `unified_canonicalization_inclusion_root_sign.circom` was reading
  `MerkleTreeInclusionProof.root` as an output when the template declares
  it as an _input_ (`lib/merkleProof.circom:64`). Changed two call sites
  from `===` (read + constraint) to `<==` (assign + constraint), which
  preserves the security property and lets the circuit compile.

---

## v0.9.0 — 2026-05-22

Feature-complete release ahead of v1.0. Holds back from 1.0 only on
the Phase 2 trusted setup contributor count (single-contributor dev
keys ship; multi-contributor ceremony tooling is in-tree and required
before v1.0).

### Added

- **In-process ZK prover endpoints.** `POST /zk/prove` (scope `prove`
  or `admin`) and `POST /zk/verify` (scope `verify`/`read`/`admin`),
  both rate-limited and key-authenticated. Verifier ships with
  vkeys for `document_existence`, `non_existence`, `redaction_validity`,
  and `unified_canonicalization_inclusion_root_sign` embedded via
  `include_str!`; prover loads `.ark.zkey` from the resolved
  `proofs_dir` at runtime.
- **AppState.proofs_dir resolution.** Resolved once at startup from
  `OLYMPUS_PROOFS_DIR` env var, Tauri `resource_dir`, exe-relative
  `proofs/keys`, or repo-relative dev fallback (first that contains
  a `verification_keys/` subdir wins).
- **OLYMPUS_ENV=production hard gate.** Binary refuses to start with
  `exit 2` if any ZK artifact in the resolved `proofs_dir` is a
  `PLACEHOLDER`-prefixed stub (i.e. setup hasn't run).
- **`prove` scope** added to `VALID_SCOPES` for `POST /key/admin/generate`
  so operators can mint dedicated prover keys without `admin` rights.
- **`proofs/phase2_ceremony.sh`** — multi-contributor Phase 2 Groth16
  ceremony orchestration with four subcommands: `prepare`, `contribute`,
  `verify`, `finalize` (with optional `--beacon`). Required for v1.0.
- **Federation feature** (`--features federation`) — Tor hidden service
  (arti-client 0.27), peer node management (add/remove/trust), checkpoint
  gossip, equivocation detection, auto-blocking, BJJ-signed checkpoints.
- **`crates/light-poseidon/`** — vendored from
  Lightprotocol/light-poseidon v0.4.0 with arkworks deps bumped to 0.6
  (upstream is still pinned to 0.5). Required because Poseidon hash
  output must remain byte-identical with existing Merkle roots.
- **`src-tauri/build.rs`** — writes `PLACEHOLDER` artifact stubs at
  build time so Tauri's `bundle.resources` glob has matching files
  before the trusted setup is run.
- **`src-tauri/src/bin/export_ark_zkey`** — converts snarkjs `.zkey`
  to arkworks-serialised `.ark.zkey` for fast in-process prover load.
- **`tauri.conf.json` bundle.resources** — ships the ZK artifacts
  (`.wasm`, `.r1cs`, `.ark.zkey`, vkey JSONs) inside the desktop bundle.

### Changed

- **arkworks 0.5 → 0.6** across the entire workspace (ark-bn254,
  ark-ff, ark-ec, ark-groth16, ark-serialize, ark-relations, ark-snark,
  ark-circom). Drops `tracing-subscriber 0.2.25` from the dependency
  tree (closes RUSTSEC-2025-0055) plus three other unmaintained-marker
  advisories. Existing Merkle roots remain byte-identical (verified via
  light-poseidon upstream regression test + 85 lib tests including
  `sign_then_verify_via_iden3_roundtrip`).
- **`db::connect_external` now runs `sqlx::migrate!`** after connect,
  fixing the silent-503 trap where pointing `DATABASE_URL` at a fresh
  schema left every DB-backed route returning 503 forever.
- **`proofs/setup_circuits.sh`** — adds the unified circuit to the
  CIRCUITS array, runs `export_ark_zkey` after Groth16 setup, and
  copies `.wasm`/`.r1cs` into `proofs/keys/` alongside the new
  `.ark.zkey`. Single-source artifact directory for the runtime.
- **`update_trust` (federation)** — validates trust status against
  the allowed `pending`/`trusted`/`blocked` set before executing the
  UPDATE, returning 400 on bad input instead of leaning on the DB
  CHECK constraint.

### Fixed

- **Unified circuit T2011 error** — hoisted per-iteration
  `Num2BitsStrict` declaration out of the section-chain `for` loop into
  a `component lengthBits[maxSections]` array (circom forbids component
  declarations inside loop scopes).
- **`AppState::new_with_error` duplicate BJJ key loading** — removed
  ~30 lines of `OLYMPUS_BJJ_AUTHORITY_KEY` env-var parsing that was
  shadowed by `bootstrap::run()`.

### Security advisory baseline

Drops 4 entries from `cargo-audit-baseline.txt` (all gone from the
lockfile after the arkworks 0.6 upgrade):

| ID                | Crate              |
| ----------------- | ------------------ |
| RUSTSEC-2025-0055 | tracing-subscriber |
| RUSTSEC-2023-0089 | atomic-polyfill    |
| RUSTSEC-2025-0141 | bincode 1.x        |
| RUSTSEC-2025-0057 | fxhash             |

---

## v1.0.0 — 2026-05-16

### Changed

- **Python ingest write path now honours `OLYMPUS_USE_GO_SEQUENCER`.** When
  the flag is enabled, `POST /ingest/commit` routes the artifact append
  through the Go sequencer (`GoSequencerClient.append_record` +
  `get_inclusion_proof`) instead of calling
  `StorageLayer.append_record` against PostgreSQL directly. Backend
  selection lives behind a new `append_via_backend` adapter in
  `api/services/storage_layer.py`, which normalises both backends into a
  single `AppendRecordResult` dataclass and maps sequencer transport
  failures to consistent HTTP statuses (`SequencerUnavailableError` →
  `503`, `SequencerResponseError` → `502`). With the flag off, behaviour
  is unchanged: the storage-layer call still runs (now dispatched to a
  worker thread so the FastAPI event loop is never blocked by the sync
  Postgres write).

### Added

- **`GoSequencerClient.get_signed_root_pair(old_tree_size, new_tree_size)`**
  in `api/services/sequencer_client.py` mirrors the renamed
  `/v1/get-signed-root-pair` endpoint on the Go sequencer. Returns a
  `SequencerSignedRootPair` dataclass with the two signed roots so
  callers can verify the signatures and compare hashes offline. This is
  not an RFC-6962 consistency proof; it is the Python wrapper for the
  same endpoint that previously lived behind the misleading
  `/v1/get-consistency-proof` name (now `410 Gone` on the Go side).
- `api/main.py` lifespan shutdown now also closes the
  `GoSequencerClient` singleton (`close_sequencer_client()`) alongside
  the older httpx client embedded in `api/ingest.py`, so both connection
  pools drain cleanly on process exit.

### Breaking Changes

- **ADR-0003: Parser identity is now bound into the SMT leaf hash domain
  separator.** The `OLY:LEAF:V1` leaf hash now appends two
  length-prefixed fields (`parser_id`, `canonical_parser_version`) after
  `value_hash`:

      BLAKE3(
          "OLY:LEAF:V1" || SEP ||
          key || SEP ||
          value_hash || SEP ||
          len(parser_id)[4B BE]               || parser_id || SEP ||
          len(canonical_parser_version)[4B BE] || canonical_parser_version
      )

  Two records produced by different parser versions now hash to distinct
  leaves. The static `OLY:LEAF:V1` prefix is unchanged; no `leaf_hash_v2`
  function is introduced. Because no ledger exists yet, there is no
  migration: all `leaf_hash`, `SparseMerkleTree.update`,
  `incremental_update`, `prove_existence`, `ExistenceProof`, the
  `cdhs-smf-rust` crate, the `cdhs_smf.proto` `LeafEntry`/`UpdateRequest`
  /`VerifyInclusionRequest`/`ProveInclusionResponse` messages, the
  `smt_leaves` Postgres schema, the proof-bundle JSON, and every
  language verifier (Python/Rust/Go/JS) require the two new fields.
  `parser_id` is `"<name>@<version>"` (fallback `"fallback@1.0.0"`);
  `canonical_parser_version` is set by operators via
  `INGEST_PARSER_CANONICAL_VERSION` (default `"v1"`). Empty strings are
  rejected. Golden vectors and `verifiers/test_vectors/vectors.json`
  ssmf blocks have been regenerated.

- **`POST /datasets/commit` and `POST /datasets/{id}/lineage` now return
  immediately with `timestamp_status="pending"` (H-5).** The RFC 3161
  timestamp call has been moved out of the request handler into a
  dedicated background worker (`api.workers.tsa_worker`). Clients that
  previously read `rfc3161_tst_hex` synchronously from the commit response
  will now always see `null` until the worker has stored a token —
  typically within a few seconds, but bounded by the configurable grace
  window `TSA_GRACE_SECONDS` (default 300). Operators must run the new
  worker process (`python -m api.workers.tsa_worker` or the
  `olympus-tsa-worker` console script) alongside the API for tokens to
  ever be persisted.
- **`GET /datasets/{id}/verify` adds a new `timestamp_state` field with
  values `verified | pending_within_grace | pending_past_grace | failed`
  (H-5).** The legacy boolean `rfc3161_valid` is preserved for backward
  compatibility but collapses pending-within-grace and pending-past-grace
  into the same `false` value. Witnesses and downstream verifiers should
  read `timestamp_state` to distinguish "still being processed" from
  "permanently failed". A row that previously rendered as
  `rfc3161_valid=false` because the inline TSA call had timed out will
  now report `timestamp_state="pending_within_grace"` (and eventually
  flip to `verified` once the worker lands a token, or `failed` once the
  sweeper or worker exhausts retries).

### Security

- **TSA call hardening (H-5 Tier 0).** `protocol.rfc3161.request_timestamp`
  now passes an explicit `timeout=5.0` to `rfc3161ng.RemoteTimestamper`,
  bounding the TCP round-trip. Previously the default 10-second timeout
  applied; combined with the synchronous inline call this allowed a hung
  TSA to pin FastAPI workers indefinitely.

### Breaking Changes

- **Sequencer endpoint renamed: `/v1/get-consistency-proof` →
  `/v1/get-signed-root-pair`** (`services/sequencer-go/internal/api/sequencer.go`)
  The original name was misleading: the handler returned a pair of signed
  roots for offline comparison, not an RFC-6962 / Trillian consistency
  proof. Anything an external verifier might have built on the old name
  would have overstated the cryptographic guarantee (H-2). The new name
  describes what the endpoint actually returns. The old path is preserved
  for one release as a deprecated alias that returns HTTP `410 Gone` with
  a body pointing to the successor (rather than a silent 301 redirect, to
  avoid masking the semantic change). The deprecated alias will be removed
  in the next release. A real RFC-6962-style consistency proof for the
  CD-HS-ST sparse Merkle tree is tracked as a follow-up; the proof shape
  differs from RFC 6962 and requires its own design.

### Documentation

- **SECURITY.md: Sequencer Token Trust Model** — Documented the v1.0 trust
  assumption that possession of the sequencer's `X-Sequencer-Token`
  bearer token grants append authority for any leaf in any shard, the
  threats this model does not defend against, the operator mitigations
  required to deploy the sequencer safely, and explicit non-goals for
  v1.0 (per-shard authorization, multi-tenant scoping, capability
  tokens) with a forward reference to Guardian replication for
  multi-party trust distribution.

### CI / Supply Chain

- **govulncheck added to `supply-chain` job** (`.github/workflows/ci.yml`)
  The Go modules under `verifiers/go/` and `services/sequencer-go/` are
  now audited on every PR alongside the existing `pip-audit`,
  `cargo audit`, and `npm audit` steps. Suppressions are managed via
  `go-vuln-baseline.txt` (mirrors the format of `pip-audit-baseline.txt`
  and `cargo-audit-baseline.txt`) and applied by
  `scripts/run-govulncheck.sh`, which post-filters `govulncheck -json`
  output by OSV id and aliases (CVE / GHSA). Only call-graph–reachable
  findings cause CI failure.

## canonical_v2 (Round 2) — 2026-03-26

### Breaking Changes

- **Merkle tree: 0x00/0x01 domain separation** (`api/services/merkle.py`)
  Internal node hashes are now computed as `H(0x01 || left || right)` and
  leaf hashes as `H(0x00 || data)`, following RFC 6962 conventions. This
  prevents a crafted leaf value from colliding with an internal node hash
  and eliminates structural ambiguity in the tree. All Merkle roots change.
  Pre-launch determination: no stored proofs reference unprefixed roots in
  a way that cannot be regenerated, so no `CANONICAL_VERSION` bump is needed.

### Fixes

- **Unicode homoglyph scrub** (`protocol/canonical.py`)
  `_scrub_homoglyphs()` replaces Unicode characters whose NFKD form is a
  single ASCII printable character with that ASCII character. This catches
  fullwidth Latin (`Ａ` → `A`), mathematical bold/italic (`𝐔` → `U`), and
  enclosed alphanumerics without touching legitimate non-ASCII (Arabic, CJK,
  accented Latin). Controlled via `scrub_homoglyphs=True/False` parameter
  on `canonicalize_document()` and `document_to_bytes()`.

- **Schema-annotated list sorting** (`protocol/canonical.py`)
  Added `sorted_list_keys: set[str] | None` parameter to
  `canonicalize_document()` and `document_to_bytes()`. Fields named in the
  set have their array values sorted deterministically using canonical JSON
  as the sort key. Default is `None` (preserve order) for backward
  compatibility.

- **Idempotency gate** (`api/ingest.py`)
  `IngestionResult` now includes an `idempotent: bool` field, set `True`
  when a duplicate submission returns the existing record instead of creating
  a new ledger entry. The existing content-hash dedup check was already
  enforced before any ledger write; this field lets callers distinguish fresh
  inserts from deduplicated returns.

- **Mixed crypto isolation** (`api/ingest.py`, `api/auth.py`)
  `hmac.compare_digest` calls replaced with `_constant_time_equals()` wrapper
  that documents its sole use is timing-safe comparison (not MAC computation).
  Clarifies the crypto boundary: BLAKE3 for hashing, Ed25519 (nacl) for
  signing, `hmac.compare_digest` only for constant-time equality.

- **Proof depth validation** (`api/services/merkle.py`)
  `MerkleProof` now carries `tree_size`; `verify_proof()` validates that
  proof depth matches `ceil(log2(tree_size))` and rejects invalid sibling
  direction values. `tree_size=0` disables the check for legacy proofs.

- **BLAKE3/Poseidon canonical-hash binding** (`proofs/proof_generator.py`)
  Added `recompute_canonical_hash()` and `_validate_canonical_hash_binding()`
  to the unified circuit validator. Before witness generation, the Python
  layer independently recomputes the Poseidon chain from `sectionCount`,
  `sectionLengths`, and `sectionHashes`, and rejects inputs where
  `canonicalHash` does not match. This closes the binding gap between the
  BLAKE3 canonicalization layer and the Poseidon ZK circuit.

## canonical_v2 (Round 1) — 2026-03-26

### Breaking Changes

- **Merkle tree: lone-node self-pair instead of promotion** (`api/services/merkle.py`)
  Lone nodes at any level of the Merkle tree are now duplicated and hashed
  (`H(node || node)`) instead of being promoted without rehashing. This
  prevents an attacker who controls batching boundaries from producing
  alternate valid roots from the same dataset. Any tree with an odd leaf
  count will produce a different root than under `canonical_v1`.

### Fixes

- **Numeric canonicalization** (`protocol/canonical.py`)
  `_canonicalize_value()` now normalises numeric types: whole floats are
  converted to `int`, non-whole floats to `Decimal`, and `NaN`/`Inf` are
  rejected with `CanonicalizationError`. This ensures semantically
  equivalent JSON representations (`100`, `100.0`, `1e2`) produce the same
  canonical bytes.

- **Merkle leaf ordering** (`api/services/merkle.py`)
  `build_tree()` now sorts leaf hashes lexicographically by default so that
  federation nodes ingesting the same dataset in different arrival orders
  produce identical Merkle roots. A `preserve_order=True` parameter is
  available for append-only log proofs where positional ordering is required.

### Migration

`CANONICAL_VERSION` has been bumped from `canonical_v1` to `canonical_v2`.
`SUPPORTED_VERSIONS` includes both `canonical_v1` and `canonical_v2` so that
the verifier can still accept proofs generated under the old version (with a
deprecation warning). A full migration layer is planned for a follow-up PR.
