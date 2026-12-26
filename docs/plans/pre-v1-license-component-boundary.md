# Pre-v1 licensing component boundary

**Status: proposed implementation plan; nonoperative.** No licensing decision,
new grant, contributor terms, or change to existing license permissions is made
by this document. The [licensing RFC](../rfcs/0000-commercial-deployment-licensing.md)
and the CLA have separate review gates.

## Reviewed baseline and evidence

Source inventory pinned to `b3eb396bfecc14e49c4ca9748f303498033f20a4`
(tree `e37507a963cd00cc8c697f7017f2642b59f12313`), after PR #2552.
The recursive tree returned 1,622 entries including directories. This is a
source and packaging inspection, not a completed copyright clearance or build
audit. Recompute inventory at the actual cutover SHA.

At this revision there is one desktop/node package, not a free verification
package plus a separate production server. The headless server is evaluation
only. The public browser verifier, PDF segmentation, and file-only trust
commands have important Apache dependencies inside the proposed runtime
boundary. Do not change licenses by directory wildcard.

## Candidate file inventory (nonoperative)

The companion [TSV inventory](pre-v1-license-component-inventory.tsv) is a
snapshot of every non-tree Git entry at the reviewed baseline, with one
explicit disposition per path. Each row includes exact Git mode/object type
and object SHA, not a claimed copyright owner or an operative license.
The complete recursive response contains 189 directory trees and 1,433
regular blobs (no symlinks or submodules; no truncated response).

| Disposition | Count | Meaning |
| --- | ---: | --- |
| Apache-candidate | 666 | Proposed open component or extraction; present license remains unchanged |
| BUSL-candidate | 182 | Potential runtime scope, **not cleared** or authorized for relicensing |
| third-party-retain | 145 | Preserve applicable upstream terms and notices, confirm provenance |
| unresolved | 440 | Mixed dependency/asset/metadata, legal text, extraction or origin review needed |
| Total | 1,433 | Exactly one row for every baseline non-tree entry |

Rationale codes distinguish parser/open verifier extractions, runtime schema
and implementation candidates, legal-text retention, generated open
artifacts, dependency locks, asset origin review and unresolved mixed
dependencies. A classification is deliberately conservative where a broad
directory includes interleaved code. Generated open artifacts have an
unresolved distribution/NOTICE provenance row until source lineage is
checked; they are still intended to remain openly verifiable. A BUSL
candidate has no ownership clearance implicit in its classification; every
row requires provenance analysis where reclassification could affect rights.
Apache-candidate means retention of the existing open boundary where
indicated, not new relicensing permission. The table is neither a legal
instrument nor a CI enforcement configuration.

This exact-baseline inventory was generated from GitHub's recursive tree
metadata, with classification decisions provided by the inspection and
ordered candidate groups above, then checked for unique paths and exact
counts. It does not classify these new plan documents or a future tree.
For a checkout-independent recheck, compare each row's path/mode/type/SHA
with `git ls-tree -r -z b3eb396bfecc14e49c4ca9748f303498033f20a4` using a
strict TSV reader, refusing duplicates and set differences. A read-only
example from a Git checkout (Python 3, no external dependencies):

```python
import csv
import subprocess

base = "b3eb396bfecc14e49c4ca9748f303498033f20a4"
inventory = "docs/plans/pre-v1-license-component-inventory.tsv"
allowed = {
    "Apache-candidate", "BUSL-candidate", "third-party-retain", "unresolved"
}
expected = {}
for item in subprocess.check_output(
    ["git", "ls-tree", "-r", "-z", base]
).split(b"\\0"):
    if item:
        meta, path = item.split(b"\\t", 1)
        mode, kind, sha = meta.decode("ascii").split()
        name = path.decode("utf-8")
        if name in expected:
            raise ValueError("duplicate tree path")
        expected[name] = (mode, kind, sha)

actual = {}
with open(inventory, encoding="utf-8", newline="") as file:
    for row in csv.DictReader(file, delimiter="\\t"):
        path = row["path"]
        if path in actual:
            raise ValueError("duplicate inventory path")
        if row["candidate_disposition"] not in allowed or not row["rationale_code"]:
            raise ValueError("unknown or missing candidate decision")
        actual[path] = (
            row["git_mode"], row["git_object_type"], row["git_object_sha"]
        )
if actual != expected:
    raise ValueError("inventory is not identical to reviewed Git tree")
print(f"{len(actual)} tracked entries match the pinned baseline")
```

Repeat the inventory for the intended operative cutover, covering every
added, deleted, moved, changed or special-mode path. Do not carry a BUSL
candidate forward based only on a file name: recheck rights, effective
dependency closure, and notices. Transition rules must treat new paths as
unclassified until reviewed.

## Path decision map

This is a candidate map for review. A BUSL candidate is eligible only when
rights are established. Any exception that is not resolved by specific path
or extracted into an independent package blocks the affected change.

| Path at reviewed revision | Proposed disposition |
| --- | --- |
| `crates/olympus-crypto/**`, `crates/olympus-manifest/**`, `crates/olympus-canonical-wasm/**` | Apache: shared primitives, dataset tooling, canonicalization |
| `verifiers/**`, `clients/**`, `proofs/zkvm/**`, `schemas/**` | Apache: standalone verification, SDK, CLI, schemas, guest and host tools, identity and fixtures |
| `docs/**` including `docs/verify/index.html`, reference/compliance and test vectors | Apache documentation and public verifier; existing third-party notices remain |
| `fuzz/**` and parser sources mounted by its harness | Apache; extract parser dependency as described below |
| `tools/**`, `scripts/**`, `docker/**`, workflow/test and build tooling under `.github/**`, `.githooks/**`, root configuration | Apache tooling; distribution notices and runtime image contents follow their actual licenses |
| `migrations/**`, `migrations-sqlite/**` | BUSL candidate: runtime schema implementation, subject to origin review; public schemas remain Apache |
| `src-tauri/**` | BUSL candidate for desktop/node orchestration, persistence, privileged API/service, worker, issuance and deployment code only; explicit Apache carveouts below take precedence |
| `app/public-ui/**` | BUSL candidate for node application shell, admin/account/node integration and other first-party application presentation; explicit Apache carveouts below take precedence |
| `vendor/**`, `LICENSES/**`, bundled fonts and third-party assets/copies anywhere | Retain applicable original license and attribution; inspect individual files, not a replacement wildcard |
| Root legal/governance/contribution texts including `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md`, `CLA.md` | Special review: preserve existing grants and notices; operative changes require separately approved legal text |
| Root dependency locks, generated outputs, root CI config and any newly introduced paths | Classify from origin and artifact graph; no automatic license inheritance through a containing directory |

### 1. Browser verifier and independent packages

`app/public-ui/public-verify/main.mjs` imports the standalone
`verifiers/javascript/verify.js`, `verify_record.js` and snapshot tree with
the noble helper dependency and sample fixture. Its `build.mjs` uses Vite from
the parent workspace and bundles the root `LICENSE` and `NOTICE` plus
dependency notices into the generated `docs/verify/index.html`. Treat the
entire public-verify source subtree, demo inputs, output, and tests as Apache.
Move its build to a dedicated Apache package/workspace (candidate
`verifiers/browser/`) or explicitly carve it out and prove it builds without
any BUSL files. Keep the existing public Pages URL. Do not change demo pins or
proof formats; no CDN, payment, node or online-license dependency.

Also retain Apache coverage for the desktop's shared offline verification
logic, not merely the new public page. Seed the exact source closure from
`app/public-ui/src/lib/{blake3,bytes,canonicalJson,checkpointV6,embeddedProof,ledgerHash,redactionBinding,safeJson,verdictCopy,verdictHelpers}.ts`,
their tests/vectors, and the verification code of
`hooks/useAuditProof.ts` and `hooks/useRedactionAudit.ts`. Resolve their imported
types/constants and native/WASM loaders; extract pure parts into the open
verifier library, keep API calls and host integration in the runtime.
For example `useRedactionAudit` fetches optional issuer key data via the API:
the stand-alone verification core must accept an independently supplied key,
not depend on that call. Keep the committed canonicalization WASM output at
`app/public-ui/src/wasm/olympus-canonical/` Apache and document its origin.

Package inventory:

- Root Cargo includes `src-tauri`, `crates/olympus-crypto` and
  `crates/olympus-manifest`; it excludes the Rust verifier, canonical WASM,
  Python native extension, fuzz workspace, zkVM guest and pg-embed vendor
  workspace. Inspect the separate lockfile graphs too.
- `clients/cli/Cargo.toml` uses the crypto and manifest path crates; its CLI
  source publication is not Cargo registry publication (`publish = false`).
  It must remain usable without the desktop build.
- `clients/python/pyproject.toml` declares Apache and LICENSE/NOTICE;
  `clients/python/native/Cargo.toml` builds against the crypto/manifest crates.
  Both pure Python and native builds remain Apache.
- `verifiers/javascript/package.json` declares Apache with explicit exports;
  test the packed verifier, client and checkpoint modules in isolation.
  `verifiers/rust/Cargo.toml` is standalone: preserve RISC Zero 3.2.0 and
  disable-dev-mode settings, independent signature checks and fixture coverage.
- `proofs/zkvm/canonicalization/{guest,host-tools}` and the committed
  `olympus_canonicalization_guest.{elf,id}` remain Apache; check source/image
  identity unchanged. No new proof generation or regenerated guest is
  justified by licensing alone.

### 2. Deterministic redaction and document format primitives

`fuzz/src/lib.rs` mounts parser sources from the desktop package by path.
The following open parser source set is the minimum explicit carveout:
`src-tauri/src/zk/segment.rs`, `src-tauri/src/zk/segment/**`,
`src-tauri/src/zk/pdf_objects.rs`, `pdf_describe.rs`, `pdf_placement.rs`,
`pdf_syntax.rs`, `pdf_word_boxes.rs` and `pdf_page_objects.rs` (all under
`src-tauri/src/zk/`). The segment subtree includes PDF text-run/width/font/
leak handling, xref, XML, OOXML and plain text implementations. Keep the
corresponding conformance vectors and fuzz tests.

Proposed extraction: `crates/olympus-document-format/` (Apache). Migrate
the above code with behavior untouched. `pdf_redaction_warnings.rs` currently
imports warning/staging types from the API: move the deterministic decision
logic and the required data-only types, not the staging state or authorization.
Review `zk/{canonicalization,chunk,snapshot}.rs` for any pure statement or
verification helper that should join the open dependency closure.

`src-tauri/src/api/redaction/bundle_v5.rs` contains both
`assemble_and_sign` and `verify`, while `table.rs` handles commitment table
construction/validation and `embedded.rs` embeds the proof bytes into PDF.
Retain/extract pure table, format, extraction and verification helpers and
their data-only types to Apache. Node-controlled signing, private key custody,
HTTP authorization, staging and persistence remain BUSL candidates. Do not
classify `bundle_v5.rs` wholesale while verification remains inside it.
`api/redaction/{selection,words}.rs` contain Axum/State/auth dependencies and
are server wrappers, not independent parser libraries. Review related files
for pure format helpers before classification.

Move or explicitly carve out the generators currently under
`src-tauri/examples/`: `gen_textrun_vectors.rs`,
`gen_xml_word_vectors.rs`, `gen_ooxml_word_vectors.rs`,
`gen_redaction_format_vectors.rs`; keep produced vectors and regression
fixtures Apache. Check that unchanged files, preimages, expected outputs and
positive/negative verification results match before/after extraction.
No new redaction promises or protocol/wire changes are part of this work.

### 3. Offline trust and key tools

`src-tauri/src/bin/olympus-trust.rs` explicitly splits file-only commands
`inspect`, `sign`, `verify`, `import-pins` from DB commands
`init-genesis`, `status`, `stage`, `accept`, `reconstruct`. The common
binary presently links `olympus_tauri_lib`. Extract the file-only commands
into an Apache standalone package (candidate `clients/trust/`), keeping
DB entry points as runtime wrappers and documenting compatible invocation.

Minimum Apache dependency audit:
`trust/offline.rs` approval generation; `trust/import.rs` pin import;
`trust/config.rs` freshness validation; pure confirmation helpers from
`trust/genesis.rs` (which also imports PgPool/install functions); pure
validation helpers from `trust/store.rs`, `trust/report.rs`,
`trust/reconcile.rs` used for offline verification. Move only the data/logic
needed for the offline closure; DB and scheduler stay runtime candidates.
Preserve trust policy, validation, pinning, and refusal behavior.

`src-tauri/src/bin/olympus-pq-keygen.rs` is a file-only key generation
command but calls `anchoring::checkpoint_pq::generate_signing_key_file`
through the runtime lib. Keep the tool and required owner-only file creation
helper Apache independently of the node so offline trust ceremony users
can generate a suitable key. Preserve no-overwrite, file-permission and
private-byte handling guarantees. Runtime signer custody remains a separate
component. Do not change actual private keys in the extraction.

## Packaging and enforcement work order

1. **Before operative terms:** prepare a machine-readable candidate path
   classifier based on the above, with exact carveouts and all files listed
   against the proposed boundary. Classify symlinks/renames, test fixtures,
   generated assets, lockfiles, source archives and distribution copies by
   provenance. Fail on newly unclassified paths; neither a root license nor a
   directory wildcard silently declares rights in them. Keep the root license
   and headers unchanged in these preparatory workstreams. Review each
   extraction separately with behavior-preserving tests.
2. **At approved cutover only:** update root license index and retain
   authoritative Apache text and notices. Resolve competing blanket Apache
   statements in README, contribution, governance, release docs and root
   manifest metadata. Preserve original applicable copyright notices; do not
   replace attribution with an ownership claim. Set accepted final BUSL text,
   Licensor, Licensed Work, Additional Use Grant, actual Change Date and
   Apache change license only after review. No CLA activation in the licensing
   patch by implication.
3. `scripts/check-license-headers.mjs` currently recognizes Apache SPDX
   identifiers and checks root `LICENSE`/`NOTICE` against bundled
   `LICENSES/LICENSE-APACHE-2.0`/`LICENSES/NOTICE-Olympus`. Replace blanket
   assumptions with exact classifier-driven SPDX checks including both
   licenses; preserve third-party byte-pinned notices. Do not silently add
   existing inconsistencies to `.license-header-baseline`. If the root
   becomes a mixed-license index, point Apache copies to the canonical
   Apache text rather than the root index. Check manifests and generated
   files outside existing header-recognized extensions separately.
4. Set per-package SPDX metadata in Cargo/JS/Python for homogeneous packages.
   Prefer node package purity after extraction rather than a misleading
   package-wide license for a mixed tree; `app/public-ui/package.json`
   currently private and has no license. Keep all independent clients
   Apache. Update workspace member/exclude lists and lockfiles for any new
   crates. `deny.toml` allows `BSL-1.0` (Boost Software License), not
   `BUSL-1.1`; if needed permit only the specifically classified first-party
   node package, never a blanket dependency exception.
5. Audit `scripts/collect-release-notices.py` first-party package list,
   `scripts/check-wheel-license-notices.py`, `scripts/release-assets.mjs`
   and tests, `scripts/verify-release.*`, release/client rehearsal workflows,
   and `.github/actions/collect-release-notices/action.yml`. Update package
   names if extracted. Review Tauri `src-tauri/tauri.conf.json` resource
   glob for `../LICENSES/*`; desktop installers/source tarballs may
   contain both Apache and BUSL material plus separately licensed fonts,
   pg-embed/PostgreSQL and other dependencies. JS npm and Python wheel
   LICENSE/NOTICE remain their Apache text; CLI release copies must not
   accidentally copy mixed root license in place of Apache text. Ensure
   dependency notice collection/SBOM identifies actual distributed artifacts
   by target and version, preserving pinned license copies and evidence;
   SBOM identification is not rights clearance.
6. Record the actual final Apache revision and first distribution/version
   under BUSL. Keep pre-cutover commits and grants intact; do not relabel
   historical downloads, rewrite history or revoke prior grants. Record
   explicitly approved calendar Change Date for the BUSL version (no later
   than the RFC's four-year limit). No license enforcement mechanism,
   proof-format changes or deployment changes are part of this slice.

## Validation gates for implementation PRs (not run for this plan)

- Comprehensively enumerate the tracked tree, reject ambiguous/unclassified
  effective path coverage, validate SPDX and notices. Exercise added,
  moved, generated and vendored files, and cross-platform path spelling.
- Build/test standalone Rust verifier, CLI and extracted crates with
  locked Cargo, including feature matrices relevant to independent use;
  example commands from their workspaces: `cargo test --manifest-path
  verifiers/rust/Cargo.toml --locked`, `cargo test --manifest-path
  clients/cli/Cargo.toml --locked`, `cargo test --manifest-path
  fuzz/Cargo.toml --locked`. Use the repository's pinned toolchain and
  existing CI jobs as authoritative for feature flags and native deps.
- Run `npm ci && npm test` inside `verifiers/javascript/`; pack and install
  the actual tarball outside the repo, build the browser page from the open
  package only, verify local samples against independently pinned keys, reject
  malformed/tampered samples, and check no node/network is needed after load.
- Build/install Python wheel in a clean environment, run existing Python
  conformance tests and license-notice validator. Match native extension
  dependency graph to the Apache package boundary.
- Run existing format/redaction/fuzz conformance tests with unchanged
  fixtures. Compare generated guest/verification identity to the approved
  baseline; all crypto and proof semantics unchanged.
- Run `node scripts/check-license-headers.mjs` (update implementation only
  in cutover), repo docs/format checks, release asset tests, dependency
  license checks and artifact-specific SBOM/notice validation for Windows,
  Linux and macOS. CI-only packaging legs must be named, not represented
  as completed. Keep required checks and the DCO gate intact.
- Prove an offline independent build of the Apache artifacts succeeds from
  a restricted source export containing only Apache paths and permitted
  third-party dependencies, with cached, locked dependencies and no BUSL
  checkout; install its artifacts and verify real positive/negative
  fixtures offline. A dependency merely labeled Apache while still
  requiring runtime sources does not pass.

## Rights and governance blockers (no approval assumed)

The proposed licensor/CLA recipient is Anthony Nay Smith Jr. This is a
proposed name, not evidence of rights in any particular file. Review and
record copyright holder/origin by relevant file/commit and basis for
relicensing (human authorship/assignment, permissions, AI tool terms,
third-party notices and code origins), preserving historical attribution. A
notice, AI-generated commit identity, repository ownership, contributor
graph or future CLA is not a chain-of-title determination. Unknown rights
must lead to documented permission, independently verified replacement
or exclusion from the BUSL work. Confirm any obligations already incurred
by pilot/funder representations; obtain counsel approval of actual terms
and use-grant language. No claim is made here that AI-only material is
copyrightable or that control over it can be asserted.

Complete the seven-day open governance review and record a human maintainer
decision under the existing process. Elapsed time does not equal approval.
Separately settle CLA rights, effective date and signature handling; DCO
remains in force until explicitly amended. Do not self-sign on behalf of
the owner. Do not merge an operative license change while any relevant
ownership or governance gate is unresolved.

No repository configuration, terms, package metadata, source headers,
proof formats, or production deployments are changed by this plan.
