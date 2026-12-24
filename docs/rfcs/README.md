# Olympus RFC Process

An **RFC** (Request for Comments) is how Olympus proposes and reviews
substantial changes before implementation. It complements two existing
mechanisms:

- **ADRs** ([`docs/adr/`](../adr/)) record a decision *that has been made* and
  the architectural rationale behind it.
- **RFCs** (this directory) propose a change and gather feedback *before* the
  decision. An accepted RFC that changes architecture typically results in a
  new ADR when it lands.

Most pull requests do **not** need an RFC. Open one only when a change is
hard to reverse, affects many contributors, or touches the trust model.

## When an RFC is required

Open an RFC for any of:

- Changes to **protocol semantics** — leaf/node hashing, SMT shape,
  canonicalization, domain separation (see the Critical Invariants in
  [`AGENTS.md`](../../AGENTS.md)).
- Changes to **ZK circuits**, the proving/verifying surface, or the ceremony.
- Changes to the **threat model** or security boundaries.
- Changes to **governance**, the contributor ladder, or release authority.
- New cross-language **verifier** contracts or wire/bundle formats.

For these, an RFC is required in addition to (not instead of) the normal PR +
review + ADR requirements in [`docs/project/governance.md`](../project/governance.md).

## When an RFC is *not* required

Bug fixes, performance work, refactors with no external behavior change,
documentation, tests, and additive non-breaking features can go straight to a
pull request. If you are unsure, open a `governance`-tagged issue and ask.

## Lifecycle

1. **Draft.** Copy [`0000-template.md`](0000-template.md) to
   `docs/rfcs/0000-my-short-title.md` (keep `0000` until numbered) and open a
   pull request. Discussion happens on the PR.
2. **Review.** Maintainers and reviewers comment. The author iterates. The
   minimum comment window and quorum follow the decision rules in
   [`docs/project/governance.md`](../project/governance.md).
3. **Disposition.** The RFC is **Accepted**, **Rejected**, or **Postponed** by
   maintainer (lazy) consensus, or by vote if consensus cannot be reached.
   Rejected/postponed RFCs are kept for the historical record.
4. **Numbering & merge.** On acceptance, the RFC is assigned the next number,
   its `Status` is updated, and the PR is merged.
5. **Implementation.** Tracked via a linked issue. Protocol/architecture RFCs
   should produce an ADR when the implementation lands.

## Index

| RFC | Title | Status |
|-----|-------|--------|
| [RFC-0001](0001-textrun-container-commitment.md) | Commit the container for `pdf-textrun` so the format can be promoted | Accepted (2026-08-02) |
| [RFC-0002](0002-xml-word-partition.md) | XML word redaction over a partition of the document | Steps 1–2 landed |
| [RFC-0000](0000-ooxml-word-partition.md) | Word redaction for Office files (`ooxml-word`) | Draft |
| [RFC-0000](0000-transparency-receipts.md) | SCITT-style transparency receipts for Olympus bundles | Draft |
| [RFC-0000](0000-pdf-text-flow.md) | PDF word redaction that hides the word's width (`pdf-textflow`) | Draft |
| [RFC-0000](0000-width-preserving-redaction.md) | Width-preserving redaction for `pdf-textrun` | Draft |
| [RFC-0000](0000-commercial-deployment-licensing.md) | Commercial deployment licensing with open verification | Draft |
| [RFC-0000](0000-contributor-license-agreement.md) | Contributor license agreement and commercial licensing readiness | Draft |
| [RFC-0000](0000-content-addressed-dataset-commitments.md) | Content-addressed dataset commitments | Draft — exact P1 core in `olympus-manifest` |

Drafts keep the placeholder `0000` until acceptance, per step 4 above — so more
than one row may read `RFC-0000` at a time. Numbered entries sort first.

The content-addressed dataset RFC is the rights-holder-facing counterpart to
[ADR-0027](../adr/ADR-0027-dataset-manifest-commitments.md); the AI Act mapping
of both layers is in [`docs/compliance/eu-ai-act-mapping.md`](../compliance/eu-ai-act-mapping.md).
Its companions are [dataset-similarity.md](dataset-similarity.md) (near-duplicate
proofs) and [dataset-proof-research.md](dataset-proof-research.md) (private-proof
experiments), both outside v1.
