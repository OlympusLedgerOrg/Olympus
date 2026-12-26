# RFC-0000: Contributor license agreement and commercial licensing readiness

| Field | Value |
|---|---|
| Status | **Draft** |
| Author(s) | OlympusLedgerOrg (maintainer proposal) |
| Date | 2026-12-23 |
| Supersedes | None |

## Summary

Propose a prospective [Contributor License Agreement](../../CLA.md) (CLA)
for outside contributions, in addition to the existing DCO. Genuine
contributors keep copyright while giving the project the additional rights
needed for future commercial licensing, subject to applicable third-party
licenses. The current Apache-2.0 license and DCO policy remain unchanged
until this proposal is reviewed and adopted.

## Motivation

The [commercial deployment licensing RFC](0000-commercial-deployment-licensing.md)
identifies contributor rights, ownership, and approved agreement text as
prerequisites for the proposed licensing transition. A DCO documents a right
to submit under the current project license; it is not a separate grant for
arbitrary future outbound licensing. A CLA addresses that gap prospectively
without transferring ownership from contributors.

## Detailed design

- The draft agreement identifies Anthony Nay Smith Jr as the proposed recipient,
  gives explicit
  commercial and alternative licensing rights, covers only grantable patent
  claims, and preserves contributor ownership and existing public licenses.
  It does not confer project governance rights.
- After the governance process approves a final version, publish that version
  at an immutable commit, with a documented effective date. Update
  `CONTRIBUTING.md`, `docs/project/governance.md`, `docs/project/MAINTAINERS.md`, `README.md`,
  `docs/README.md`, and `.github/PULL_REQUEST_TEMPLATE.md` together so that the
  contribution and merge instructions consistently require DCO and the CLA.
  Keep the project license unchanged by this adoption.
- Require the signed agreement before merging contributions first submitted
  after the effective date. An existing submission may be resubmitted
  voluntarily or covered by a separate express agreement; never treat silence
  or a Git attribution trailer as acceptance. Do not block ordinary issue
  reports, questions, security disclosures, or review discussion.
- Use a manual maintainer check initially, rather than introduce a new
  third-party service with repository permissions. Contributors arrange
  signature collection through the maintainer's project contact address
  listed in [SECURITY.md](../../SECURITY.md), using a separate subject for
  contributor administration. Verify the contributor's connection to
  the submitting GitHub account through a response on the PR, and obtain
  authority documentation for employer-owned material. The public PR
  confirmation should record the agreement version and coverage only, not
  a signature, legal name, private email, or identity document.
- Retain the signed version, immutable revision, signature, acceptance
  date, verified account and any necessary authority details in a restricted
  maintainer record with a controlled backup. Check all distinct rights
  holders in the changes, not merely the PR opener or commit author.
  Recheck contributors and scope when the head changes. Unknown,
  disputed, unsigned, or unverified rights block merge pending clarification.
- For the maintainer's own work, document the provenance and actual rights
  holder; no self-contract with the same legal person is needed. Automation
  and dependency-update bots cannot sign a CLA or claim copyright; record
  actual third-party provenance and applicable rights instead.
- A CLA is not retroactive. A historical ownership review remains required
  before any commercial cutover. Missing rights must be resolved independently
  through an appropriate grant, verified replacement, or exclusion. Incorrect
  AI attribution is not evidence of assent by the unrelated account.
- No protocol, wire format, proof verification, cryptographic, or database
  changes. No new required CI, no weakened review rules and no bypass.
  A machine-enforced CLA workflow may be proposed separately if contribution
  volume warrants it; do not represent manual review as an automated check.

## Security & invariant impact

The existing threat model, ledger Critical Invariants, license compliance,
and required CI are unchanged. Signing a CLA is not proof of authorship.
Maintainers must verify assent and authority, and avoid publishing signed
forms and unnecessary personal data. A public PR label by itself is not
evidence of assent.

## Alternatives considered

- DCO only: low friction but does not independently grant broader licensing rights.
- Copyright assignment: greater consolidation of ownership but unnecessarily
  intrusive for the proposed approach.
- An external CLA bot now: additional accounts, permissions and data processing
  for a solo-maintainer project; consider only after the agreement is adopted.

This proposal draws on the distinction between retention of copyright and
broader outbound licensing in the
[Harmony contributor agreement guide](https://www.harmonyagreements.org/guide).
It is not a verbatim Harmony or Apache Foundation form.

## Drawbacks & risks

A broad commercial grant may discourage contributions. Signed agreements
cannot cure pre-existing unlicensed material, automatically solve copyright
issues in AI-assisted code, or revoke public Apache-2.0 grants. A nonexclusive
license is not ownership of another contributor's copyright. Manual
verification requires careful recordkeeping and must not be delegated to
a bot. Any later commercial license must comply with existing third-party
terms and the authorized governance transition.

## Unresolved questions and adoption checklist

- The maintainer supplied Anthony Nay Smith Jr as the proposed recipient.
  Confirm the recipient's authority and intended lawful successor provisions;
  the GitHub account name alone is not a legal entity.
- Obtain independent legal review, including the scope of patent grants,
  commercial sublicensing, signatures, and handling of records and privacy.
- Complete the governance review: open for at least seven days, then record
  the maintainer decision under the bootstrapping rule. Assign the RFC number
  and disposition before implementation.
- Approve an effective date and the private signed-record workflow. Validate
  review examples for a new individual contributor, employer-owned change,
  multiple contributors, automated dependency update, unrelated co-author
  trailer, and new commits after approval.
- Land the contribution-policy amendments only after approval. Until then
  the CLA remains a draft and no signatures are solicited.
