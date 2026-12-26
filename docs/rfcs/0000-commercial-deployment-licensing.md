# RFC-0000: Commercial deployment licensing with open verification

| Field | Value |
|-------|-------|
| Status | **Draft** |
| Date | 2026-12-21 |
| Supersedes | None |

## Summary

Propose a prospective Business Source License 1.1 (`BUSL-1.1`) for the
first-party Olympus production node and desktop runtime while keeping the
protocol, shared cryptographic libraries, document parsers, redaction
segmenters, dataset tooling and independent verifiers under Apache 2.0. The
commercial boundary is running the node in production, not interpreting a
document or independently verifying its proof. Revenue from supported
deployments and integration would fund independent audits, maintenance and
development.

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
| First-party application code in `src-tauri/`, `migrations/`, `migrations-sqlite/` and `app/public-ui/` | BUSL-1.1, except the document parsers and redaction segmenters below and explicitly identified Apache-2.0 verifier modules |
| Document parsers and redaction segmenters: `pdf_*.rs`, `segment.rs` and `segment/` under `src-tauri/src/zk/` | Apache-2.0 |
| `fuzz/` | Apache-2.0 |
| Repository tooling and packaging in `tools/`, `scripts/` and `docker/` | Apache-2.0 |
| Vendored code, fonts and other third-party components | Existing applicable licenses |
| Future enterprise functionality | BUSL-1.1 for node-side enterprise functionality, once implemented |

The desktop application and headless node currently share the
`olympus-desktop` Cargo package. No independent sequencer or enterprise package
is assumed. This boundary can be implemented without introducing new services
or changing proof formats. The table is a proposal, not a complete inventory:
any first-party path it does not name must be classified before the cutover
(see [Transition](#transition), step 3).

The document parsers and redaction segmenters stay Apache-2.0 wherever they
live, so that anyone can interpret a document and see how it divides into
redactable units without the node. Most of them already compile outside the desktop crate:
`fuzz/` mounts them by path (`fuzz/src/lib.rs`). The exception is
`pdf_redaction_warnings.rs`, which imports types from the node's redaction API;
that dependency must be removed, or the types made Apache-2.0, before the
cutover.

### Proposed license parameters (not effective terms)

Use the unmodified [Business Source License 1.1 text](https://mariadb.com/bsl11/)
with the following proposed parameters. The maintainer has supplied the
proposed licensor name; that does not establish ownership or legal authority
over any particular file.

| Parameter | Proposed value |
|-----------|----------------|
| Licensor | Anthony Nay Smith Jr |
| Licensed Work | Identified first-party production node and desktop runtime files of the designated version, excluding the Apache components and third-party material |
| Additional Use Grant | Candidate below, subject to final legal and governance approval |
| Change Date | Set a calendar date for each released version, no later than four years after its first public distribution under BUSL-1.1 |
| Change License | Apache-2.0 |

The Change Date is not set in this draft: the first BUSL version and its
distribution date have not been established. Existing Apache releases and
grants remain unchanged. BUSL-1.1 is source-available, not an open-source
license before conversion. The separate Apache components remain open source.

### Candidate Additional Use Grant for review

The intended free production uses of the Licensed Work are:

- Personal, nonbusiness use by individuals.
- Public-interest reporting, investigative journalism, publication and
  preservation of public records, including those activities performed by
  paid journalists and commercial newsrooms.
- Noncommercial research, education and public-interest nonprofit work,
  excluding operation as a commercial service for other entities.
- Government public-records preservation, disclosure and verification.
- Independent witness-only operation, including participation in federation,
  without providing commercial ledger hosting or production ingestion to
  others.

Evaluation, development, testing and independent security review remain
permitted under the applicable license. This proposal does not make free
production permission contingent on a document count, a specific client,
an account with Olympus, or an online license check.

Other production operation of the BUSL Licensed Work, including commercial
internal compliance, commercial AI dataset processing, commercial data
products, and managed ledger hosting, would require a separate commercial
license. The relevant use is the deployed runtime, whether driven by the
desktop UI, CLI, SDK or direct HTTP. Charging for the use of the Licensed
Work must not restrict the independently Apache-licensed protocol, components
or independent implementations. Interpreting a document with the Apache parsers,
or verifying a proof, never requires a commercial license, including for a
business.

This is a proposed description of the Additional Use Grant, not the final
legal clause. Counsel should resolve the scope of mixed-purpose organizations,
hosting on behalf of exempt users, public-interest journalism, research,
government contractors and witness-only operation before license publication.
No license-enforcement code, telemetry, verification paywall or network
restriction is proposed by this RFC.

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

The target is a **pre-v1 cutover**, as soon as the legal, component-boundary,
governance and distribution gates pass. Do not wait for a customer or a
production server to start the licensing work. Prepare the following in
parallel, with the applicable review window preserved:

1. Pin the reviewed Apache baseline and inventory first-party paths, copyright
   and contributor provenance, including AI-assisted development, copied
   third-party code, notices and tool terms. Unknown rights block the affected
   material; resolve by documented permission, verified replacement or exclusion.
   Review the [proposed CLA](../../CLA.md) independently; it cannot retroactively
   establish rights in historical contributions.
2. Map the Apache dependency graph and separate shared proof and verification
   logic from the node. In particular inspect browser verifier modules under
   `app/public-ui/`, file-only `olympus-trust` verification commands under
   `src-tauri/`, and the document parsers and redaction segmenters under
   `src-tauri/src/zk/`, which stay Apache-2.0. Prefer extraction to an Apache
   crate or library; if extraction is not yet practical, identify exact Apache
   paths with explicit notices and a standalone build that does not require
   BUSL-only code. Do not assume the entire UI or node directory can safely be
   relicensed by a single wildcard.
3. Prepare the actual licensing diff on a separate draft PR: exact path-level
   coverage, authoritative license texts with final parameters, package and
   per-file SPDX metadata, preserved third-party notices, and README, governance,
   contribution and release documentation that agree. Check all Cargo
   workspaces, Python packages, JavaScript packages, generated/browser assets,
   installers and source distributions. Keep the existing Apache license text
   for Apache material. Fail closed on unclassified first-party files or
   inconsistent license declarations; require Apache verifier artifacts to build
   independently and verify known good and tampered fixtures offline.
4. Obtain approval for the final legal wording and ownership/rights evidence.
   Complete the governance process, including the seven-day open review and
   recorded maintainer decision, before changing the current governance or
   license. No license adoption by silence, draft PR, or AI-generated signature.
5. Identify and preserve the **actual final Apache revision** at cutover. Record
   its full SHA and existing applicable license; the maintainer may publish an
   appropriate signed historical tag. Do not rewrite history, remove old
   downloads or claim retroactive restrictions. Record the first version
   released under BUSL-1.1 and its explicit Change Date.
6. Before distribution, validate build/package metadata and license notices
   against the actual artifacts, SBOMs and dependency obligations. Prove
   independent verification remains possible without a node, payment or
   network access. No proof, crypto, wire-format or database change belongs
   in this licensing slice.
7. Plan production server and federation work separately, after the cutover.
   This RFC proposes no transport, trust-model or deployment change; those need
   their own proposals and release gates. Do not represent the existing
   evaluation-only headless node as deployable production software.

The two review tracks are independent: the CLA has its own adoption requirements
and records, and the licensing PR must not be merged before the licensing
prerequisites are met.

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

- Evidence that the proposed licensor, Anthony Nay Smith Jr, has sufficient
  rights to the exact relicensed material.
- Counsel-approved Additional Use Grant, production-use boundaries and
  contributor terms.
- Distribution-specific license compliance evidence.
- Version-specific Change Date and final distribution scope. Customer feedback
  is valuable for commercialization but is not a prerequisite to preparing the
  license cutover.

These issues must be resolved before the cutover. A draft RFC does not grant
or withdraw licensing permissions.
