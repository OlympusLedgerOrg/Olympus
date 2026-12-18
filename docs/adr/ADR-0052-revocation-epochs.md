# ADR-0052: Issuer-signed monotonic revocation epochs

- **Status:** Proposed (2026-12-17); implemented: core format, producer, server judgment, JS/Python mirrors
  Core is `olympus_crypto::revocation_epoch` (feature `revocation-anchor`).
  The producer (append-only records, signed epochs, retained pin), the
  server judgment on credential verify and SBT scope resolution, and the
  JavaScript and Python verifier mirrors land together with it.
- **Builds on:** ADR-0048 (SLH-DSA credential signatures; V2 issue/revoke
  statements bind quorum policy, audit M8), ADR-0044 (SMT shard-root
  attestation shape), the verdict-anchoring invariant (no VALID without
  naming its anchor; trust input never taken from the artifact under test;
  otherwise UNANCHORED).

## Context

Audit M8 bound quorum policy into issuer/revoker signatures, closing quorum
downgrade by column nulling. One residual was left explicit: clearing both
`revoked_at` and `revoked_pq_signature` restores the genuine
pre-revocation row, and no row-local signature can distinguish that from
never-revoked. The same holds for restoring a whole pre-revocation
database snapshot. Revocation state therefore cannot live only in the row
it describes.

## Decision

Revocation state is a monotonic, issuer-signed epoch over the root of the
revoked set:

- The revoked set is the `sbt-revocations` SMT shard: key =
  `shard_record_key("sbt-revocations", commit_id)`, value = the
  credential's V2 revoke digest, leaf provenance fixed
  (`olympus-revocation-epoch-v1` / `v1` / `none`). The epoch binds the
  shard subtree root — the same root shape checkpoints sign.
- Each revocation advances the epoch by exactly one. The epoch statement
  is one SLH-DSA-SHA2-256s signature, domain also the FIPS 205 context:

  ```text
  epoch = BLAKE3("OLY:SBT:REVOCATION-EPOCH:V1" || lp(suite) || key_id
                 || u64be(epoch) || prev_epoch_digest || set_root
                 || u64be(revoked_count) || i64be(issued_at_unix))
  ```

  Genesis is epoch 0 over the empty set with a zero prev digest. The
  signer is the credential authority key; verifiers resolve it from their
  own pins, never from the artifact.

- "Not revoked" is an anchored absence claim: a non-membership proof
  against the epoch's signed set root. Verdicts are
  `NOT_REVOKED_AS_OF {epoch, set_root}`, `REVOKED {epoch, set_root}`,
  `UNANCHORED {reason}`, `MALFORMED {reason}` — never plain VALID, and a
  missing epoch or proof is UNANCHORED, never not-revoked.
- Freshness is retained state. A verifier pins the newest epoch digest it
  has accepted; an epoch below the pin is `revocation_epoch_rollback_below_pin`,
  a different digest at the pinned epoch is
  `revocation_epoch_equivocation_at_pin`. Replaying an old epoch to a
  verifier that never saw a newer one yields at most an as-of verdict
  naming that old epoch.
- The node retains its pin outside the database in a protected app-data
  location. Restoring the database to an older epoch while keeping the pin
  causes a refusal; clearing row columns alone does not undo the revocation
  recorded in the signed set. Publishing epoch digests via
  checkpoint/OpenTimestamps is future work. Whole-machine rollback rolls
  back both the database and the pin, and needs an independent retained pin
  or published evidence to detect.
- Producer rule: recompute the epoch root from append-only revocation
  records and authenticate the retained history before signing a successor
  (slice 3 M3 rule). Enforcement rule:
  Credential verify and auth scope resolution judge against
  the latest epoch at or above the pin, not the row columns; half-cleared
  or snapshot-restored state refuses by name. Hard cutover, pre-v1: no
  legacy fallback treats a bare DB row as not-revoked.
- Signer withdrawal. When the head's signer is no longer trusted for
  `revocation_authority` (its pin removed after a rotation or compromise),
  normal verification still accepts that head only if the retained pin names
  exactly that epoch and digest: the node pinned it only after verifying
  it under the then-trusted key, and the digest binds every field and the
  key ID. The node's trusted successor key then signs the next epoch,
  chained to that head, and later heads verify under the successor with
  digest-only ancestry back to the pin. A head past the pin under a
  withdrawn key is refused as `revocation_epoch_signature_invalid`, so a
  stolen key cannot extend the log on this node. Operator order: bring
  the pin up to the head first (any credential verify advances it while
  the key is still trusted), then withdraw the key. If the key is
  withdrawn while the pin trails the head, use the recovery procedure
  below; do not restore trust in the old key. Offline verifiers hold their
  own pins and are unaffected by this node rule.

### Recover a committed head after signer withdrawal

1. Keep the old signer withdrawn and retain the existing
   `revocation-epoch.pin`. Stop all instances using this database and pin
   before recovery. Do not edit or replace the pin by hand.
2. Obtain the exact **committed** head epoch and digest from evidence
   retained independently of the database under recovery. For example,
   use a trusted off-host copy of the node's `revocation epoch committed`
   event captured before withdrawal. The node emits that event after the
   fresh revocation commits and before trying to publish the pin. Do not use an
   epoch or digest copied from the database under recovery, or a log whose
   integrity or pre-withdrawal provenance you cannot establish.
3. Set `OLYMPUS_REVOCATION_RECOVERY_PIN=<epoch>:<64 lowercase hex digits>`
   for one startup. It authorizes exactly one head, not a signing key.
   The node requires the existing pin, the exact recovered head, digest
   ancestry back to the existing pin, and matching revocation sets. If
   the pin changes during verification or any check fails, recovery refuses.
4. Confirm the `revocation pin recovered` log event, then remove the
   setting. Ordinary verification
   resumes against the advanced pin; only a trusted successor may extend
   it. If no independently retained evidence exists (including a crash
   before a commitment event was retained), leave recovery unset and
   remain fail-closed. This mechanism cannot reconstruct evidence that
   was never retained.

## Alternatives rejected

- **Checkpoint-anchored revocation SMT only.** Checkpoint production is
  snapshot-driven per shard; a revocation-only shard needs snapshot
  records to trigger checkpoints, and server-side freshness still needs a
  retained pin because DB rollback deletes checkpoint rows too. The epoch
  digest can still be checkpoint-published as the external leg.
- **Append-only ledger record per revocation.** Inclusion proves revoked,
  but absence still needs SMT non-membership plus a freshness pin —
  strictly more machinery for the same guarantee.

## Consequences

- Offline verifiers gain an epoch-absence leg (JS/Python mirror PRs) with
  the same verdict vocabulary; a valid old epoch proves absence only as
  of then.
- Issuer-key compromise: pin removal remains the operator rule, and the
  signer-withdrawal rule above keeps revocation working across it. Epoch `issued_at` is signer-claimed; verdicts name
  epoch and root, not the clock.
