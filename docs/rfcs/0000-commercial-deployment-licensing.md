# RFC-0000: Commercial deployment licensing with open verification

| Field | Value |
|-------|-------|
| Status | **Draft** |
| Date | 2026-12-21 |
| Supersedes | None |

## Summary

Propose a prospective commercial license for Olympus production node and
desktop deployments while keeping the protocol, shared cryptographic libraries,
dataset tooling and independent verifiers under Apache 2.0. Revenue from
supported deployments and integration would fund independent audits,
maintenance and development.

The current project license and contribution policy remain in force during
review. This RFC is a proposal under [governance](../project/governance.md), subject to
the governance review window and approval before any licensing cutover.

## Detailed design

| Component | Proposed license |
|-----------|------------------|
| Protocol specifications, schemas and test vectors | Apache-2.0 |
| `crates/olympus-crypto/`, `crates/olympus-manifest/`, `crates/olympus-canonical-wasm/` | Apache-2.0 |
| `verifiers/`, `clients/`, `proofs/zkvm/` | Apache-2.0 |
| `docs/compliance/` | Apache-2.0 |
| First-party application code in `src-tauri/`, `migrations/` and `app/public-ui/` | Commercial source-available, with explicitly identified open verifier modules |
| Vendored code, fonts and other third-party components | Existing applicable licenses |
| Future enterprise functionality | Commercial, once implemented |

The desktop application and headless node currently share the
`olympus-desktop` Cargo package. No independent sequencer or enterprise package
is assumed. This boundary can be implemented without introducing new services
or changing proof formats.

The proposed commercial terms would permit evaluation, development,
independent auditing and security research, as well as independent witness-only
operation without a fee. Production ledger operation and commercial hosting
would require a commercial license. Counsel must draft the specific grants,
definitions and exceptions, including permissions required by third-party
licenses.

## Independent verification

Anyone receiving evidence must retain access to the relevant open verifier,
protocol specification, test vectors, guest identity and verification
parameters. Verification must work offline with independently supplied trust
anchors and without a paid license, license check or Olympus-operated service.
Independent implementations of the protocol remain permitted.

The licensing change requires no modifications to ledger commitments, proof
formats, signatures, trust pins or federation interoperability. Format changes
need their own technical rationale, versioning and migration process.

## Transition

1. Complete ownership and contributor-rights review, including rights associated
   with AI-assisted development. Obtain approved license text and contributor
   agreements.
2. Resolve distribution-specific third-party attribution, source availability
   and license coverage gaps. Validate release SBOMs against actual artifacts.
3. Complete the governance review and record approval.
4. Tag the final reviewed Apache-licensed first-party revision as
   `apache-final`, publish its full commit hash, and preserve the historical
   source and release records with their applicable licenses.
5. In the first post-transition revision, establish an explicit component
   licensing index, license texts, package metadata, file-level SPDX
   declarations, contribution policy and matching CI/release checks. Preserve
   applicable third-party rights and attribution.
6. Require fresh artifact-level licensing evidence and independent offline
   verification before releasing a commercial distribution.

Past recipients retain rights granted under Apache 2.0. Existing forks may
continue operating under those terms. The cutover does not alter historical
commits or their license grants.

Production sales also depend on supported deployment and independent audit
readiness. The current [headless node](../guides/headless-node.md) is an evaluation
binary.

## Alternatives and risks

Apache 2.0 with paid services offers the simplest adoption path but provides
less control over future commercial deployment. Open core depends on proven
demand for paid features. Business Source License 1.1 provides a time-limited
production restriction before conversion to an open-source license. Dual
licensing requires sufficient rights to license the same work under both sets
of terms.

A source-available commercial model may increase procurement friction and
reduce outside contributions. Existing Apache forks remain competitors.
Licensing cannot establish customer demand or replace engineering quality,
independent security review and dependable support.

## Unresolved questions

- The identity of the commercial licensor and evidence of sufficient rights.
- Counsel-approved production, evaluation, witness and audit permissions and
  contributor terms.
- Distribution-specific license compliance evidence.
- Customer feedback on the proposed commercial model.

These issues must be resolved before the cutover. A draft RFC does not grant
or withdraw licensing permissions.
