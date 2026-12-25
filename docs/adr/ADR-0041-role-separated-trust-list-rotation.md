# ADR-0041: Role-separated trust-list rotation, quorum enforcement, and signer activation

- **Status:** Proposed (2026-07-21)
- **Amendments:** [Amendment 1](#amendment-1-post-quantum-only-keys-2026-12-10), post-quantum-only keys, accepted by the owner 2026-12-10. [Amendment 2](#amendment-2-past-issuer-windows-2026-12-23), past issuer windows, chosen by the owner 2026-12-23.
- **Decision owners:** Olympus maintainers
- **Security boundary:** BJJ authority acceptance and local signing-key activation
- **Builds on:**
  - `api/trusted_issuers.rs` — the existing multi-issuer trust set introduced for audit finding M-3.
  - ADR-0005 — canonical length-prefixed (`lp`) message framing.
  - ADR-0009 — Poseidon and Baby Jubjub EdDSA.
  - ADR-0031 — append-only transition attestations and reconstructable state.
  - ADR-0033 — checkpoint-quorum co-signatures. This ADR reuses the shape of domain-separated M-of-N verification, not the checkpoint message domain.
- **Supersedes:** The implicit policy that every entry in `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` is authorized for every BJJ-backed trust purpose.
- **Does not change:** Any ledger leaf or node hash, SMT proof, circuit, verification key, ceremony-manifest artifact format, credential signature domain, checkpoint signature domain, or snapshot-persistence signature domain.

## Context

Olympus currently resolves its BJJ issuer trust set once at process startup from the node bootstrap key and `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON`. The resulting flat list is consumed by unrelated security domains, including SBT-backed scope resolution and ZK ceremony-manifest verification.

This creates four problems:

1. **Authority is not scoped by role.** Presence in one shared list implicitly authorizes a key for every consumer.
2. **Trust configuration has no list-level freshness.** A stale or replayed trust list can remain in use without a signed sequence, expiry, or predecessor binding.
3. **Rotation is neither authenticated nor reconstructable.** Operators edit environment variables and restart nodes without a signed, append-only transition record.
4. **The bootstrap exception prevents complete revocation.** A bootstrap key injected outside versioned trust state becomes a permanent parallel root.

The current design also conflates two different questions:

- **Read side:** which public keys this node accepts as authorized.
- **Write side:** which locally held private key this node uses for each signing purpose.

This ADR separates those concerns.

## Decision

Replace the unscoped startup trust list with a role-separated, signed, versioned trust-list state machine. The authoritative runtime trust state is derived from a validated snapshot and append-only transition history. Environment variables may supply one-time bootstrap material and local policy limits, but they do not remain an unaudited second trust database after genesis.

Local signer activation is implemented as a separate, purpose-typed subsystem with its own records and sequence space.

## 1. Trust-list snapshot

```rust
pub struct TrustListSnapshotV1 {
    pub format_version: u16,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub activation_at: i64,
    pub previous_snapshot_digest: Option<[u8; 32]>,
    pub active_roles: BTreeSet<TrustRole>,
    pub entries: Vec<TrustedIssuer>,
    pub rotation_policies: BTreeMap<TrustRole, RotationPolicy>,
    pub recovery_keys: BTreeMap<TrustRole, BabyJubJubPubKey>,
}

pub struct TrustedIssuer {
    pub pubkey: BabyJubJubPubKey,
    pub roles: BTreeSet<TrustRole>,
    pub valid_from: i64,
    pub valid_until: i64,
}

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrustRole {
    CredentialAuthority,
    RevocationAuthority,
    CheckpointAuthority,
    FederationAuthority,
    CeremonyCoordinator,
    RealmAuthority,
}
```

`RealmAuthority` is reserved for ADR-0042 and grants nothing until a consumer explicitly requests that role.

### Snapshot invariants

A valid snapshot must satisfy all of the following:

- `format_version == 1`.
- Genesis is the unique snapshot with `sequence == 1` and `previous_snapshot_digest == None`.
- Every later snapshot increments sequence by exactly one and names the digest of the immediately preceding accepted snapshot.
- `issued_at <= activation_at < expires_at`.
- `activation_at` is the single authoritative activation timestamp for genesis, routine rotation, and recovery. It is part of `canonical_snapshot_body` and therefore covered by the snapshot digest and every authoritative approval signature.
- Snapshot lifetime is within the operator-configured maximum.
- `active_roles` is canonically ordered and contains only defined protocol roles.
- Every issuer's `roles` set is non-empty.
- Entries and issuer-role sets are canonically ordered.
- Duplicate public keys merge only when all non-role metadata is identical; otherwise parsing fails as ambiguous.
- Public-key coordinates pass existing BJJ validation.
- `valid_from` and `valid_until` are mandatory.
- Each issuer satisfies:

```text
snapshot.issued_at <= issuer.valid_from < issuer.valid_until
issuer.valid_until <= snapshot.expires_at
```

  Amendment 2 keeps the first bound for genesis only. A successor's issuer may start before the successor's `issued_at`, but only over history its predecessor already granted.

- For every role in `active_roles`, at least one issuer contains that role and satisfies `issuer.valid_from <= snapshot.activation_at < issuer.valid_until`.
- Every role in `active_roles` has exactly one rotation policy and one recovery key.
- Roles not in `active_roles` grant no runtime authority, even if an entry, policy, or recovery key for that role is present for staged migration purposes.
- A snapshot may not remove a role from `active_roles` implicitly; doing so is a governed change affecting that role and must satisfy its prior policy or recovery authorization.

The protocol proves only that the signed snapshot assigns each active role at least one issuer whose declared validity window covers the signed `activation_at`, and that runtime trust decisions occur while the snapshot remains fresh. It does not prove private-key possession, signer availability, independent custody, or the truth of statements made by an authorized issuer.

Legacy environment entries may omit validity windows only as genesis-import input. Genesis tooling must materialize bounded values before producing the signed snapshot.

The canonical snapshot digest is:

```text
BLAKE3(
  "OLY:TRUST:SNAPSHOT:V1" ||
  canonical_snapshot_body
)
```

`canonical_snapshot_body` includes `activation_at`, `active_roles`, role-scoped policies, recovery keys, and every issuer field. It uses one normative deterministic encoder with published test vectors. Default Serde JSON output is not itself a protocol encoding.

## 2. Role-scoped governance

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationPolicyProfile {
    Production,
    LocalOnly,
}

pub struct RotationPolicy {
    pub profile: RotationPolicyProfile,
    pub signers: Vec<BabyJubJubPubKey>,
    pub threshold: u16,
}
```

`profile` is part of the signed canonical snapshot body. Policy validation is machine-checkable:

- signers are unique and canonically ordered;
- `1 <= threshold <= signers.len()`;
- `Production` requires `threshold >= 2`;
- `LocalOnly` may use `threshold == 1`;
- a production node rejects any active role governed by a `LocalOnly` policy unless the node itself is explicitly running the separately named local-only deployment mode;
- changing a policy profile is a governed change authorized by the prior policy.

The profile records the intended enforcement mode; it does not prove signer independence, separate custody, or that two listed public keys are controlled by different people or devices.

Each role has its own policy in `rotation_policies`. Two roles may intentionally use identical policies, but that is an explicit signed choice.

A routine transition is authorized under the relevant role policies in the **currently accepted** snapshot, never the candidate snapshot. A candidate therefore cannot lower its own threshold, replace its own signers, and self-authorize.

A transition modifying multiple roles must satisfy every affected role's prior policy.

## 3. Transition states and ordered activation

```rust
pub enum TrustTransitionState {
    Staged,
    Accepted,
    Active,
}
```

- **Staged:** Canonical encoding, signatures, role scope, and transition invariants have been validated. Staging is advisory and does not reserve a sequence slot.
- **Accepted:** The node has made a durable monotonic commitment to the transition.
- **Active:** The snapshot is currently effective for trust decisions.

Once a successor is Accepted, the node must not accept a conflicting successor for the same predecessor and sequence, even before the accepted snapshot becomes Active.

A successor may become Active only when:

1. its predecessor is the current Active snapshot;
2. its sequence is exactly the predecessor sequence plus one;
3. its `previous_snapshot_digest` matches the predecessor digest;
4. its signed `activation_at` is greater than or equal to the predecessor's signed `activation_at`;
5. the decision-time clock has reached the signed `activation_at`; and
6. freshness, coverage, and authorization checks still pass at activation time.

Retroactive activation that would place a successor before its predecessor is rejected. The activation scheduler processes accepted successors strictly in sequence order and performs activation as one atomic state change. On restart, reconciliation loads the current Active snapshot, walks only the contiguous Accepted successor chain, and activates eligible snapshots in order. It fails closed on a gap, conflicting successor, decreasing signed `activation_at`, or an eligible successor whose predecessor is not Active.

A transition record distinguishes at least `validated_at` and `accepted_at`, and records the authoritative `activation_at` copied from the immutable signed snapshot. No unsigned database or request field may override that timestamp.

## 4. Freshness and rollback protection

Required production configuration:

```text
OLYMPUS_TRUST_LIST_MAX_AGE_SECS
OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS
```

An Accepted or Active snapshot must satisfy continuously:

```text
now >= issued_at - permitted_clock_skew
now < expires_at
now - issued_at <= OLYMPUS_TRUST_LIST_MAX_AGE_SECS
expires_at - issued_at <= OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS
```

Maximum age is not merely an acceptance-time check. Every trust decision must re-evaluate the current Active snapshot's age and fail closed once `now - issued_at` exceeds `OLYMPUS_TRUST_LIST_MAX_AGE_SECS`, even when `expires_at` is still in the future. The scheduler must stop using a stale Active snapshot and must not activate a successor through a stale predecessor unless the contiguous successor itself can be validated and atomically activated under the previously authorized transition. Startup reconciliation performs the same checks before exposing any trust-dependent service; if no fresh Active snapshot can be established, production startup exits with code `2`.

The node persists the highest accepted sequence, its digest, and enough transition metadata to reconstruct the accepted chain outside the replaceable trust-list file.

A snapshot is rejected when it:

- rolls back to an older sequence;
- presents a different digest at an already accepted sequence;
- skips a sequence without a complete validated chain;
- names the wrong predecessor digest;
- is expired or implausibly future-dated;
- violates role-coverage invariants;
- violates activation ordering;
- or lacks authorization under the previous accepted policy.

Development mode may relax missing freshness configuration or expiry of a locally generated development snapshot. It must not silently accept invalid signatures, malformed keys, predecessor mismatch, same-sequence equivocation, unauthorized role mutation, activation reordering, or canonicalization failure.

Rollback resistance in the initial implementation is relative to the integrity and persistence of the local accepted-state store. This ADR does **not** claim resistance to rollback of an entire machine or VM snapshot together with every local state store. Strong rollback resistance across that boundary requires an external anchor, TPM-backed monotonic counter, remote witness, or equivalent mechanism.

This ADR does not change the current ceremony-manifest timestamp semantics. A future manifest-format change must sign the artifact timestamp before issuer validity can safely be evaluated against that timestamp rather than the decision-time clock.

## 5. Quorum domain separation

The shared verification loop is extracted without allowing callers to pass untyped raw field elements.

```rust
pub(crate) struct QuorumMessage(Fr);

fn verify_generic_quorum(
    message: &QuorumMessage,
    signers: &[QuorumSigner],
    threshold: usize,
    sigs: &[CollectedSignature],
) -> QuorumStatus;
```

Only domain-specific constructors may create a `QuorumMessage`.

Routine trust rotation binds the complete transition:

```rust
pub fn trust_rotation_message(
    previous_snapshot_digest: &[u8; 32],
    next_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    activation_at: i64,
) -> QuorumMessage;
```

Its canonical message is:

```text
OLY:TRUST:ROTATE:V1 ||
  lp(previous_snapshot_digest) ||
  lp(next_snapshot_digest) ||
  lp(previous_sequence_be64) ||
  lp(next_sequence_be64) ||
  lp(activation_at_be64)
```

Recovery uses a separate constructor and domain:

```text
OLY:TRUST:RECOVER:V1 ||
  lp(role) ||
  lp(previous_snapshot_digest) ||
  lp(recovery_snapshot_digest) ||
  lp(previous_sequence_be64) ||
  lp(next_sequence_be64) ||
  lp(reason_code) ||
  lp(activation_at_be64)
```

`verify_quorum`, `verify_checkpoint_quorum`, and trust-rotation verification become thin wrappers over the shared normalize/deduplicate/verify/count/threshold core. Existing SBT and checkpoint message construction and behavior remain unchanged and require regression coverage.

## 6. Append-only transition records

Each transition candidate persists as an insert-only record containing at least:

- previous and next sequence;
- previous and next digest;
- canonical next-snapshot bytes or a durable reference;
- transition type;
- transition state;
- validation and acceptance times, plus the signed snapshot `activation_at`;
- authorization thresholds, profiles, and signer sets;
- submitted signatures and valid signer identities;
- verification result;
- and, for recovery, the reason code.

```rust
pub enum TrustTransitionKind {
    Genesis,
    Rotation,
    Recovery,
}
```

Staged candidates do not reserve protocol sequence numbers. Multiple Staged candidates may exist for one predecessor and proposed `next_sequence`; each is identified by candidate ID and digest and is immutable once written. Candidates are never discarded, overwritten, or mutated. Rejection, supersession, acceptance, and activation are represented only by appended lifecycle events that reference the original candidate.

```rust
pub enum TrustCandidateEventKind {
    Rejected,
    Superseded,
    Accepted,
    Activated,
}
```

The database enforces successor uniqueness only once a candidate reaches `Accepted` or `Active`, using equivalent partial unique constraints for:

- `next_sequence`;
- `next_snapshot_digest`; and
- `(previous_snapshot_digest, next_sequence)`.

Acceptance must atomically acquire those constraints, update the monotonic accepted-state marker, and append an `Accepted` lifecycle event referencing the immutable candidate. If another candidate already owns the successor slot, acceptance fails without changing the candidate and appends a terminal `Rejected` or `Superseded` event containing the stable reason and winning candidate or transition reference. Activation similarly appends an `Activated` event; it does not rewrite either the candidate or acceptance event. Every lifecycle change is additive: no candidate, transition, or event row is updated or deleted, and corrections are represented only by later appended records.

This requires a forward database migration. It does not alter ledger hashes, SMT state, circuits, or verification keys.

## 7. Offline recovery

Each role has one pinned offline recovery key that is not a member of that role's routine quorum.

A recovery transition must:

- reference the currently accepted snapshot;
- increment sequence by exactly one;
- produce a complete replacement snapshot;
- be signed by the recovery key pinned for the affected role;
- install a new routine policy or primary authority for that role;
- and rotate the recovery key when operationally possible.

A role-specific recovery key may modify only the recovering role's effective content. For a snapshot `S` and role `r`, define the canonical per-role projection:

```text
project(S, r) = canonical_encode(
  r in S.active_roles,
  sorted [(issuer.pubkey, issuer.valid_from, issuer.valid_until)
          for issuer in S.entries where r in issuer.roles],
  S.rotation_policies.get(r),
  S.recovery_keys.get(r)
)
```

For every unrelated role `u`, recovery requires:

```text
project(previous_snapshot, u) == project(recovery_snapshot, u)
```

This semantic projection permits a shared `TrustedIssuer` entry's role set to change for the recovering role without falsely treating an unrelated role as modified. Implementations must compare the canonical projections, not serialized whole-entry bytes.

The only global envelope fields permitted to change during role-scoped recovery are:

- `sequence`, which must increase by exactly one;
- `previous_snapshot_digest`, which must become the current accepted digest;
- `issued_at`, `expires_at`, and signed `activation_at`, subject to normal freshness, lifetime, role-coverage, and ordered-activation bounds.

`format_version` must remain unchanged for a V1 recovery. All other snapshot content is governed through the per-role projections above. A transition affecting multiple roles requires valid recovery authorization for every affected role or authorization through the relevant routine policies.

```rust
pub enum RecoveryReason {
    QuorumCompromise,
    QuorumUnavailable,
    KeyLoss,
    EmergencyRevocation,
    OperatorDirectedTest,
}
```

Recovery must not depend on the Axum server being available. Genesis import, recovery, reconstruction, and acceptance of a signed recovery file ship as pre-server CLI paths.

Compromise of enough routine quorum keys to meet a role's threshold can authorize a malicious transition before recovery occurs. Expiry, monitoring, and offline recovery may bound damage; they do not prevent threshold compromise.

## 8. Genesis authorization boundary

Genesis is not a rotation because no previous snapshot exists, but production genesis is still a domain-separated, threshold-authorized operation.

```rust
pub struct GenesisApprovalPolicy {
    pub profile: RotationPolicyProfile,
    pub signers: Vec<BabyJubJubPubKey>,
    pub threshold: u16,
}
```

The approval policy is supplied explicitly to `node-admin init-genesis`, canonically encoded, displayed with the snapshot digest for operator confirmation, and persisted with the genesis record. Its signer set is unique and canonically ordered. `1 <= threshold <= signers.len()`; `Production` requires `threshold >= 2`, while `LocalOnly` may use threshold `1`. Production mode rejects a `LocalOnly` genesis approval policy.

The exact canonical approval message is:

```text
OLY:TRUST:GENESIS:V1 ||
  lp(snapshot_digest) ||
  lp(canonical_snapshot_body) ||
  lp(canonical_genesis_approval_policy)
```

`canonical_snapshot_body` is the complete body used by `OLY:TRUST:SNAPSHOT:V1`, including sequence, validity bounds, signed `activation_at`, `active_roles`, issuer entries, role policies, and recovery keys. The verifier recomputes `snapshot_digest` from those same bytes and rejects any mismatch before checking approvals. Every bootstrap signature must verify against this exact `OLY:TRUST:GENESIS:V1` message; signatures over a digest alone, another encoding, another policy, or another genesis payload are invalid. Duplicate signatures from one signer count once, signatures from keys outside the approval signer set do not count, and acceptance requires the configured threshold.

Authoritative genesis additionally requires:

1. Explicit CLI invocation, for example `node-admin init-genesis`.
2. Exclusive database access.
3. Demonstrable absence of any prior Accepted state.
4. Operator confirmation of the snapshot digest and approval-policy digest.
5. Successful verification of the approval threshold in production.

The current primary key and `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` may be consumed once as genesis-import material. After genesis is accepted:

- the signed snapshot and transition chain are authoritative;
- startup does not re-add the bootstrap key;
- legacy environment entries do not expand the trust set;
- and changing legacy environment variables does not mutate accepted state.

Compatibility import must be explicitly enabled, must warn prominently, becomes unavailable once persistent genesis exists, and is prohibited for the production Phase-2 ceremony.

## 9. Runtime trust API

Callers stop scanning a raw `Vec<TrustedIssuer>`.

```rust
pub trait TrustResolver {
    fn issuer_is_active_for(
        &self,
        pubkey: &BabyJubJubPubKey,
        role: TrustRole,
        at: i64,
    ) -> bool;

    fn active_issuers_for(
        &self,
        role: TrustRole,
        at: i64,
    ) -> Vec<&TrustedIssuer>;

    fn snapshot_sequence(&self) -> u64;
    fn snapshot_digest(&self) -> [u8; 32];
}
```

`at` is the decision-time clock unless a consumer's artifact format cryptographically binds its own timestamp. Unsigned artifact timestamps must not be supplied as trust-decision time.

## 10. Local signer activation

The trust list defines **who is authorized**. The signer subsystem defines **which authorized private key this node currently uses**.

Signer activation is not a `TrustTransitionKind` and does not share the trust-transition sequence space.

```rust
pub enum SigningPurpose {
    CredentialIssuance,
    Revocation,
    CheckpointSigning,
    FederationCosigning,
}

impl SigningPurpose {
    pub fn required_trust_role(self) -> TrustRole {
        match self {
            SigningPurpose::CredentialIssuance => TrustRole::CredentialAuthority,
            SigningPurpose::Revocation => TrustRole::RevocationAuthority,
            SigningPurpose::CheckpointSigning => TrustRole::CheckpointAuthority,
            SigningPurpose::FederationCosigning => TrustRole::FederationAuthority,
        }
    }
}

pub struct SignerActivationRecord {
    pub sequence: u64,
    pub purpose: SigningPurpose,
    pub previous_pubkey: Option<BabyJubJubPubKey>,
    pub next_pubkey: BabyJubJubPubKey,
    pub trust_snapshot_sequence: u64,
    pub trust_snapshot_digest: [u8; 32],
    pub activated_at: i64,
}

pub struct ActiveSigners {
    pub credential_issuer: ArcSwapOption<SigningIdentity>,
    pub revocation_signer: ArcSwapOption<SigningIdentity>,
    pub checkpoint_signer: ArcSwapOption<SigningIdentity>,
    pub federation_cosigner: ArcSwapOption<SigningIdentity>,
}
```

A signer activation is valid only when the record's `trust_snapshot_sequence` and `trust_snapshot_digest` identify the snapshot that is **Active and effective at `activated_at`**. An Accepted historical or future snapshot is insufficient.

Validation proceeds as follows:

1. Read the current effective trust snapshot for `activated_at` and the current activation sequence and active public key for `purpose`.
2. Require the trust snapshot's sequence and digest to equal the record's referenced sequence and digest.
3. Require `record.sequence == current_purpose_sequence + 1` and `record.previous_pubkey == current_purpose_pubkey`.
4. Require `next_pubkey` to be active for `purpose.required_trust_role()` at `activated_at` in that snapshot.
5. Immediately before committing, atomically re-read or lock both the effective trust-state marker and the purpose-specific signer state.
6. Reject the activation if the effective trust sequence or digest changed, the purpose-specific sequence or active public key changed, the key is no longer authorized, or `activated_at` no longer falls under that effective snapshot.
7. In one transaction or equivalent compare-and-swap boundary, append the activation record, advance the purpose-specific sequence by exactly one, and replace that purpose's active signer. No other purpose's signer or sequence is modified.

This prevents reactivating a revoked key by referencing an older accepted snapshot, closes the race where a trust rotation becomes Active between initial validation and signer activation, and prevents lost updates or out-of-order replacement when two activations target the same signing purpose concurrently.

One identity may initially populate all four slots to reproduce current behavior. The architecture nevertheless preserves purpose separation so future roles can use different custody models, including HSM-backed and disk-backed identities.

Signer-activation records are append-only and auditable. Sequencing is independent per `SigningPurpose`; there is no shared global signer-activation sequence.

## 11. Failure behavior and observability

Production fails closed with exit code `2` on:

- missing required trust policy;
- expired or excessively old snapshots;
- rollback, gaps, predecessor mismatch, or activation-order violations;
- same-sequence equivocation;
- malformed or ambiguous entries;
- invalid role policies or policy profiles;
- insufficient valid signatures;
- unauthorized role mutation;
- invalid recovery scope;
- invalid genesis approval;
- canonicalization disagreement;
- role-coverage failure;
- stale signer-activation references;
- or inability to read persisted monotonic state.

Logs identify stable reason codes, the rejected sequence, transition kind, previous and candidate digests, required and valid signature counts, and affected roles. They must not expose private keys, secret configuration, or credentials.

Metrics should expose the active sequence, seconds until expiry, last accepted transition time, rejected-transition count by reason, and whether staged or accepted successors exist.

## Security invariants

1. Trust for one role never implies trust for another.
2. A key holds multiple roles only when signed state explicitly says so.
3. No startup-only key bypasses the accepted snapshot.
4. Routine transitions are authorized under prior role policies.
5. Signatures bind the complete predecessor-to-successor transition.
6. Accepted sequence numbers increase by exactly one.
7. Every non-genesis snapshot commits to its predecessor.
8. A node rejects state older than its persisted accepted state.
9. Conflicting Accepted snapshots at one sequence fail closed; Staged candidates do not reserve that sequence.
10. Active snapshots advance only from the current Active predecessor with nondecreasing signed `activation_at`.
11. Expired or excessively old policy cannot remain trusted indefinitely.
12. Routine quorum members alone cannot invoke recovery.
13. A role's recovery key cannot modify another role's canonical effective projection.
14. Current trust state reconstructs from immutable accepted transitions.
15. Every conforming implementation computes identical digests and approval messages.
16. Existing credentials keep their original signature meaning; this ADR changes only whether an issuer is currently accepted for a role.
17. Local signer activation is independently auditable, strictly sequenced per purpose, replaces the expected current key, and may use only a key recognized by the current effective trust snapshot.
18. Trust decisions continuously reject an Active snapshot after its maximum age, regardless of its later `expires_at`.

## Threat model

This ADR protects against stale trust configuration, replay of older trust lists, accidental cross-role key use, unauthorized below-threshold changes, partial or reordered updates, out-of-order activation, unsigned activation-time substitution, loss of a routine quorum, replay of genesis approvals onto another payload, reactivation of locally revoked signing keys through historical snapshots, concurrent signer-activation lost updates, and untraceable manual trust edits.

It does not protect against compromise of enough quorum keys to meet a configured threshold, simultaneous compromise of a role's routine quorum and recovery key, malicious software bypassing verification, rollback of all local and external monotonic anchors, unsafe operator policy, multiple signer entries controlled by one adversary, unavailable authorized private keys, or false claims signed by an otherwise authorized issuer.

A valid trust-list decision proves only that Olympus accepted an issuer for a stated role under the configured policy, that the issuer's declared validity covers the signed activation timestamp, that the Active snapshot is fresh at decision time, and that the transition history was recorded. It does not prove private-key possession, signer availability, independent control, or the truth of an authorized issuer's assertions.

## Alternatives considered

- **Keep one shared flat issuer list:** Rejected; it preserves implicit cross-role authority and has no authenticated history.
- **Use separate environment variables per role:** Insufficient; it adds role separation but not freshness, rollback resistance, quorum authorization, or auditability.
- **Use per-entry expiration only:** Insufficient; it cannot prove that the list itself is current.
- **Sign individual add/remove operations:** Rejected; partial operations create ordering, omission, and crash-consistency hazards.
- **Let the candidate policy authorize itself:** Rejected; a candidate could lower its own threshold and self-validate.
- **Use the routine quorum as recovery:** Rejected; recovery must remain useful when the routine quorum is compromised or unavailable.
- **Depend on a central online trust-list service:** Rejected as the sole mechanism; distribution may be centralized for convenience, but acceptance remains local and cryptographic.

## Consequences

### Positive

- Credential, revocation, checkpoint, federation, ceremony, and future realm authority become explicitly separated.
- Unified keys remain supported only through explicit signed role assignments.
- Trust updates become atomic, authenticated, monotonic, and reconstructable.
- Nodes detect stale, rolled-back, equivocated, and out-of-order state.
- Routine rotation and catastrophic recovery use structurally separate keys.
- Genesis approvals bind the complete genesis payload and approval policy.
- Local signing-key activation gains purpose separation, current-state binding, and auditability.
- Existing credential, checkpoint, circuit, and SMT formats remain unchanged.

### Costs and risks

- Production gains real key-management and expiry responsibilities.
- Incorrect clock or lifetime configuration can prevent startup.
- Nodes must protect a monotonic accepted-state marker.
- Recovery-key custody requires a documented offline process.
- Canonical encoding becomes a security-critical protocol surface.
- Partial unique constraints and activation reconciliation require careful transactional implementation.
- Legacy migration and pre-server recovery tooling require care.
- The shared quorum-verifier extraction touches existing call sites and requires behavior-preservation tests.

## Implementation plan

1. Introduce `TrustRole`, `RotationPolicyProfile`, snapshot, policy, transition, and recovery types.
2. Implement canonical snapshot, per-role projection, genesis approval, and transition encoders with cross-platform test vectors.
3. Extract the shared typed quorum-verification core and preserve existing SBT/checkpoint behavior.
4. Add trust-rotation, recovery, and genesis message constructors and verifiers.
5. Implement the role-aware `TrustResolver` API.
6. Update credential and ceremony consumers to request explicit roles.
7. Implement the genesis authorization boundary and legacy import.
8. Add persistent accepted-state, partial successor-uniqueness constraints, and append-only transition tables.
9. Implement role-scoped offline recovery and pre-server CLI paths.
10. Remove unconditional bootstrap-key injection after genesis.
11. Add startup freshness, rollback, coverage, policy-profile, and equivocation checks.
12. Add an ordered activation scheduler and startup reconciliation that atomically promote contiguous Accepted snapshots at their signed `activation_at`.
13. Implement purpose-typed `ActiveSigners` and append-only signer-activation records with atomic effective-state rechecks.
14. Add CLI commands to inspect, stage, sign, verify, accept, activate, reconstruct, recover, and initialize genesis. Built as `olympus-trust`, except `recover`, which waits for step 9, and `activate`, which the owner dropped on 2026-12-25: step 12's scheduler and startup reconciliation already activate a due successor.
15. Document rotation, expiry monitoring, backups, recovery custody, and disaster recovery.
16. Exercise one routine rotation, stale-node rejection, ordered activation, signer activation, reconstruction, and recovery dry run before production ceremony use.
17. Deprecate the legacy flat issuer environment variable after migration tooling is proven.

## Required validation

Tests must cover at least:

- explicit multi-role keys and wrong-role rejection;
- signed active-role membership and coverage;
- mandatory issuer bounds;
- production and local-only policy profiles, including rejection of threshold `1` under production;
- expired, old, and future-dated snapshots;
- rollback, skipped sequence, wrong predecessor, and same-sequence equivocation;
- multiple immutable Staged candidates without sequence reservation, append-only rejection/supersession events, and atomic acceptance conflict handling;
- duplicate and conflicting issuer entries;
- duplicate quorum signatures and threshold boundaries;
- candidate-policy self-authorization attempts;
- atomic multi-role transitions;
- signed activation timestamps for genesis, rotation, and recovery; issuer coverage at that timestamp; decreasing-activation-time rejection; predecessor-active enforcement; and restart reconciliation;
- stale-node rejection and continuous maximum-age failure for already-Active snapshots, including scheduler and restart behavior;
- recovery replay, wrong predecessor, unrelated-role projection preservation, and shared-entry role removal;
- trust-state reconstruction;
- canonical digest and genesis approval-message stability across platforms;
- genesis approval replay rejection for changed snapshot bodies, digests, signer sets, profiles, or thresholds;
- legacy genesis import followed by bootstrap-key removal;
- active-signer rejection for unrecognized keys and historical accepted snapshots;
- atomic rejection when effective trust state changes during signer activation;
- per-purpose sequence-gap, stale-`previous_pubkey`, and concurrent replacement rejection;
- independent signer-purpose activation;
- and regression tests proving the extracted generic verifier preserves existing SBT and checkpoint behavior.

## Rollout gate

ADR-0041 must be implemented, documented, and operationally exercised before:

- ADR-0042 relies on `RealmAuthority`;
- the production multi-contributor Phase-2 ceremony makes coordinator trust load-bearing across consumer nodes;
- or Olympus represents trust-list rotation as recoverable and rollback-resistant.

Until then, the current mechanism remains manually distributed startup configuration, not a complete trust-management protocol.

## Amendment 1: post-quantum-only keys (2026-12-10)

- **Status:** Accepted by the owner 2026-12-10 (proposed the same day).
- **Owner direction (2026-12-10):** drop Baby Jubjub; the repository is post-quantum only. This amendment applies that direction to the trust list. It carries no BJJ key and no hybrid rule.
- **Required by:** ADR-0048, which says trust-list approvals and rotation history must root in independently provisioned post-quantum trust before they can authorize final-format evidence. Until this amendment is implemented, post-quantum evidence verifies only against statically pinned keys with no rotation: `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` for SBTs and `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` for checkpoints.
- **Suite:** SLH-DSA-SHA2-256s (FIPS 205), wire name `slh-dsa-sha2-256s`, the suite the SBT and checkpoint signers already use.

### Why a replacement, not a bridge

Every V1 key is a Baby Jubjub key. The genesis CLI (implementation step 7) has not shipped, so no database holds an accepted V1 snapshot (see `src-tauri/src/trust/mod.rs`). This amendment therefore **replaces** the V1 snapshot and approval formats with V2 and deletes V1, with no V1-to-V2 transition. A node that finds an accepted V1 snapshot fails closed, as for any unsupported `format_version`. Every `BabyJubJubPubKey` and `TrustPubKey` in this ADR's sections 1 to 10 reads as `PqPubKey` below, and "BJJ validation" in §1 reads as the suite and length checks in A1.1.

### A1.1 Keys and identity

```rust
pub struct PqPubKey {
    pub suite: String,       // exactly "slh-dsa-sha2-256s"
    pub public_key: Vec<u8>, // 64 bytes for that suite
}

pub fn enc_pq_key(k: &PqPubKey) -> Vec<u8> {
    lp(k.suite) || lp(k.public_key)
}
```

A parser rejects any suite other than `slh-dsa-sha2-256s` and any public key that is not exactly 64 bytes, and never maps an unknown suite to a known one. Adding a suite is a later amendment with its own vectors. A verifier also pins the minimum suite it accepts for each role, as ADR-0048 requires.

The key is the identity. Inside the trust list, an issuer, policy signer or recovery key is its `enc_pq_key` bytes. An artifact names its signer by that artifact class's key ID, `BLAKE3(<class key domain> || public_key)`, for example `OLY:SBT:PQ:KEY:V1` for credentials and `OLY:CHECKPOINT:PQ:KEY:V1` for checkpoints. A verifier recomputes the key ID from each pinned key and never trusts a key carried by the artifact.

An operator who signs for several roles with separate key files, such as the checkpoint and credential keys, appears as separate entries, one per key, each with its own roles. Nothing in the trust list links them, and no consumer needs it to.

### A1.2 Snapshot V2

`TrustListSnapshotV2` has the same fields and invariants as V1, with `format_version == 2` and every key a `PqPubKey`. The issuer encoding becomes `lp(enc_pq_key(pq)) || lp(roles) || i64(valid_from) || i64(valid_until)`. Each policy signer and recovery key is `lp(enc_pq_key(..))` where V1 has `lp(enc_pubkey(..))`. All other framing is V1's. Entries, signers and roles sort by their canonical encodings. The digest is:

```text
BLAKE3("OLY:TRUST:SNAPSHOT:V2" || canonical_snapshot_body_v2)
```

V1's uniqueness rules carry over with the PQ key in place of the BJJ key:

- entries with the same key merge only when all non-role metadata is identical, and parsing otherwise fails as ambiguous;
- policy signers are unique;
- a role's recovery key is not a member of that role's routine policy (§7).

The per-role projection (§7) encodes each issuer tuple as `(enc_pq_key, valid_from, valid_until)` and the policy and recovery key in their V2 form.

### A1.3 Approvals

Genesis, rotation and recovery keep their V1 message layouts under new domains, because their inputs are now V2 digests and policies:

```text
OLY:TRUST:GENESIS:V2   (same layout as OLY:TRUST:GENESIS:V1)
OLY:TRUST:ROTATE:V2    (same layout as OLY:TRUST:ROTATE:V1)
OLY:TRUST:RECOVER:V2   (same layout as OLY:TRUST:RECOVER:V1)
```

Each is the 32-byte BLAKE3 output that the V1 constructors already produce. An approval is one SLH-DSA-SHA2-256s signature over those 32 bytes in pure mode, with the domain string as the FIPS 205 context. Nothing is reduced into a field element. The shared quorum core (§5) counts at most one valid signature per policy signer, ignores signatures from keys outside the policy, and requires the threshold. `QuorumMessage` wraps the 32-byte digest in place of `Fr`. A recovery approval is one signature under the role's recovery key.

### A1.4 Consumers

- **Runtime trust API (§9).** `issuer_is_active_for` takes a `PqPubKey`. A new lookup, `issuer_for_key_id(class_key_domain, key_id, role, at)`, finds the active entry whose key has the given key ID, for artifacts that name only a key ID. A consumer verifies with the matched entry's key and never with a key carried by the artifact.
- **SBT issuers.** `CredentialAuthority` and `RevocationAuthority` entries supply the keys for `OLY:SBT:PQ:ISSUE:V2` and `OLY:SBT:PQ:REVOKE:V2`, and `FederationAuthority` entries supply the `OLY:SBT:QUORUM:V3` roster keys. Credentials name the issuer by `OLY:SBT:PQ:KEY:V1` key ID.
- **Checkpoints.** `CheckpointAuthority` entries supply the `OLY:CHECKPOINT:PQ:V1` keys. A checkpoint names only its key ID, so the verifier uses `issuer_for_key_id`.
- **Static pins.** Once consumers switch to the resolver (implementation step 6), `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` and `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` become genesis-import material, and `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` is deleted rather than imported. Each pin file maps key ID hex to public-key hex, and the importer rejects a pin whose label is not the key ID of its key.
- **Signer activation (§10).** `previous_pubkey` and `next_pubkey` become `PqPubKey`s. A node activates a signer only if it holds the matching private key.

### A1.5 What this does not change

ADR-0041's state machine, freshness rules, recovery scope and `LocalOnly` and `Production` thresholds are unchanged. So are the ledger and SMT hashes. ADR-0048's rule that SBT quorum credentials need 2 ≤ M ≤ N with N ≥ 2 stays separate from a `LocalOnly` 1-of-1 trust policy. The removal of BJJ from credentials, checkpoints, federation and API-key derivation is recorded in those components' own ADRs and changes, not here.

### A1.6 Costs

Each approval is one SLH-DSA signature: 29,792 bytes raw, about 59.6 KB as hex. A 2-of-3 rotation therefore carries about 60 KB of raw signatures, against a few hundred bytes with BJJ. Each key adds 64 bytes plus framing to the snapshot. Signing is offline and rare, so the time cost is small.

### A1.7 Implementation and validation

These steps join the implementation plan:

- A1. In `crates/olympus-crypto/src/trust_list.rs`, replace `TrustPubKey` with `PqPubKey` and add the V2 snapshot, encoders, projection and approval constructors, behind the `slh-dsa` feature. Delete the V1 forms and the BN254 range check. Generate cross-platform vectors.
- A2. Make the quorum core (§5) and `src-tauri/src/quorum/trust.rs` verify SLH-DSA approvals over the 32-byte digest.
- A3. Add `issuer_for_key_id` to the resolver and switch the SBT and checkpoint verifiers to it at step 6.

Required validation adds:

- vectors for the V2 snapshot digest, projection and all three approval messages;
- rejection of an unknown suite, a wrong-length key, a duplicate entry with different metadata, a repeated policy signer, and a recovery key that is also a routine signer;
- an approval signed under the wrong domain context, or over another transition's digest, counting zero;
- a recovery that changes another role's key, rejected by the projection check;
- a pin whose label is not its key's ID, rejected at import;
- an accepted V1 snapshot, rejected at startup.

## Amendment 2: past issuer windows (2026-12-23)

- **Status:** Chosen by the owner, 2026-12-23. It is implemented in `TrustListSnapshot::validate` and `TrustListSnapshot::check_history_carried_forward`, both in `crates/olympus-crypto/src/trust_list.rs`. The node (`src-tauri/src/trust/store.rs`) runs the second check, and rule 5's recovery check, when it accepts a rotation or recovery and when it reloads its accepted chain at startup.
- **Found by:** review of implementation step 6. Once an artifact verifies under the Active snapshot, an artifact signed at time `t` needs an entry whose window covers `t`. Credentials verify under the snapshot after genesis; checkpoints will once step 6's checkpoint half lands, where `OwnCheckpointRow::verify_own` and record evidence resolve the signer through `SnapshotTrustResolver::issuer_for_key_id`.

### Problem

§1 required every issuer to satisfy `snapshot.issued_at <= valid_from`. Under that rule, the current Active snapshot cannot cover any time before it was issued. After genesis, and again after every renewal that §4's maximum age forces, every credential issued before the newest issuance stops granting scopes and stops verifying. Once checkpoints verify under the snapshot, the same would hold for every checkpoint signed earlier: bundle export, record evidence, monitor serving, and the continuity check a node runs before it signs its next checkpoint would all refuse it. Retired keys could not be kept either, though keeping retired keys is how static pins preserve history.

### Decision

1. **Genesis cannot reach back.** A genesis issuer still satisfies `snapshot.issued_at <= valid_from`. Trust from before genesis is not imported (the pre-v1 database is wiped).
2. **A successor may keep past windows.** A non-genesis issuer needs only `valid_from < valid_until <= snapshot.expires_at`. A retired key stays listed with a window that closed before the successor was issued, exactly as a retained closed-window pin did.
3. **History is carried forward, never created.** For each successor entry with `valid_from < successor.issued_at`, the stretch before that issuance, `[valid_from, min(valid_until, successor.issued_at))`, must lie inside the predecessor's window for the same key. The entry's effective roles, those also in the successor's `active_roles`, must be among the roles the predecessor effectively granted that key, those also in the predecessor's `active_roles`. A listed role that is not active grants nothing (§1), so a staged role is not history: activating it later cannot reach back. Otherwise the transition is refused (`HistoryNotCarriedForward`), whatever approvals it carries. By induction from rule 1, no snapshot grants a key for any time before some snapshot first listed it. A rotation quorum therefore cannot back-date a new key or role to vouch for artifacts signed earlier.
4. **Dropping a key revokes its history.** A successor that omits a key, or shortens its past window, makes the artifacts that key signed in the dropped stretch unverifiable under the new snapshot. That is the response to compromise. It matches the existing rule that an operator removes a compromised pin.
5. **A recovery renews only the role it recovers.** Re-issuing a snapshot renews every role's freshness (§4). A recovery is authorized by one role's recovery key and may change only that role (§7). Under §1's old bound, a recovery could move `issued_at` no later than the earliest unchanged window of another role. To keep that limit, a recovery may keep a past window only for entries whose effective roles are the recovering role alone; otherwise it is refused (`RecoveryRenewsUnrelatedRole`). Renewing other roles takes a rotation under their own policies.

### Consequences

- An operator renewing a snapshot must copy each still-trusted key's window forward unchanged, or shorten it on purpose.
- A key keeps one window per snapshot (§1's duplicate rule). A successor cannot give an existing key a new role going forward while that key's window reaches into the past, because the new role would apply to the past too. To grant a new role, list a new key.
- Freshness is unchanged: every decision still requires the current Active snapshot to be fresh.
- Fresh credential acceptance still requires the window to cover the decision time, so a retired entry grants no new scopes.
- Once checkpoints verify under the snapshot, a checkpoint verifies at its own signed timestamp. A retired key that is still listed could then verify a checkpoint dated inside its old window, as a retained pin can today. That is why a compromised key must be dropped (rule 4), not merely retired.
- The upgrade is one-way. A binary without this amendment validates every accepted link at startup and refuses the first successor that keeps a past window. Once such a successor is accepted, that older binary therefore refuses the whole chain and, in production, exits; a later successor does not repair it.
- The snapshot encoding, the digest and the approval messages are unchanged. Snapshots valid under the old rule stay valid.
