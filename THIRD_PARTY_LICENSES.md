# Third-Party Licenses

Olympus first-party material is distributed under [Apache License 2.0](LICENSE).
Incorporated third-party components retain their applicable licensing terms.

CI publishes CycloneDX inventories through the supply-chain job in
[ci.yml](.github/workflows/ci.yml). Release and preview artifacts also carry
SBOMs and attestations. License declarations in package metadata are inventory
evidence. They require validation against the actual distributed components,
license texts and copyright notices.

## Significant license classes

| License class | Examples and scope | Redistribution obligations |
|---------------|--------------------|----------------------------|
| Apache-2.0, MIT, BSD, ISC and other permissive licenses | Rust and JavaScript dependencies including Tauri, Axum, BLAKE3 and Noble | Preserve applicable license texts, copyright notices and Apache NOTICE material. Resolve license alternatives and conjunctions accurately. |
| MPL-2.0 | Rust CSS and selector dependencies, including `cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext` and `selectors`. Frontend inventory includes Lightning CSS and its native packages. The Python SDK HTTP extra resolves a dependency on certifi. | For covered code distributed in executable form, make the covered source available and inform recipients how to obtain it. Review build-only and runtime components separately. |
| LGPL | Linux GLib, GTK and WebKitGTK system libraries, depending on the packaging target | Verify the actual libraries and license versions, linking and replacement/relinking rights, source availability, notices and compatible distribution terms. |
| PostgreSQL License | PostgreSQL 15.16, obtained at runtime through the embedded PostgreSQL downloader | Preserve the upstream copyright and license. Inspect the exact platform archives and applicable dependency notices. |
| OFL-1.1 | Fonts in `app/public-ui/public/fonts/` | Preserve the font-specific copyright and license notices. The fonts may not be sold on their own. |
| CC-BY-4.0, BlueOak-1.0.0, PSF-2.0, Python-2.0 | Observed frontend dependency metadata outside the ordinary MIT/Apache/BSD classes | Review the exact dependency and distribution scope, and satisfy applicable attribution and other conditions. |
| NCSA plus MIT/Apache alternatives | `libfuzzer-sys` in the two development fuzz harnesses | Satisfy applicable notices if distributed. The harnesses are separate from the desktop release graph. |

The Rust dependency policy in [deny.toml](deny.toml) permits MPL and LGPL under
their applicable conditions and has no general GPL allowance. Passing a
dependency policy check does not establish that an installer meets all
redistribution requirements.

The frontend inventory is derived from the pnpm lockfile, including development
and optional platform packages. For distribution, resolve the actual packages
and assets that went into each frontend bundle. Similarly, Rust inventories
must be matched to release targets and feature configurations. Python SDK
dependency ranges must be resolved for the distributed wheel or environment.

## Vendored and downloaded components

- `vendor/pg-embed-local/` is a modified upstream crate. Its [MIT license](vendor/pg-embed-local/LICENSE)
  includes the upstream copyright notice.
- `vendor/ppv-lite86-patched/` retains its [MIT](vendor/ppv-lite86-patched/LICENSE-MIT)
  and [Apache](vendor/ppv-lite86-patched/LICENSE-APACHE) licenses.
  [Provenance](vendor/ppv-lite86-patched/PROVENANCE.md) describes the patch.
  The packaged copy includes the upstream MIT notice.
- `vendor/sigstore/trusted_root.json` is a pinned Sigstore trust
  artifact. Its [provenance](vendor/sigstore/PROVENANCE.md) records
  its origin and digest. The [repository version of the target](https://github.com/sigstore/root-signing/blob/c9bda74ad2221f938f7d2e0295ca3aad2da710a8/targets/trusted_root.json)
  is byte-identical to the vendored artifact. That exact commit contains the
  [Apache-2.0 license text](https://github.com/sigstore/root-signing/blob/c9bda74ad2221f938f7d2e0295ca3aad2da710a8/LICENSE),
  SHA-256 `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4`,
  and no separate NOTICE file was identified in its tree. The license text is
  preserved in the installer resources and its digest is checked in CI.
  Separately applicable terms for the trust material itself require review.
- The canonicalization guest ELF and browser WASM are compiled artifacts with
  separate Cargo roots and lockfiles. Review their dependency notices as well
  as the source libraries.
- The embedded database is acquired at runtime. The pinned PostgreSQL 15.16
  upstream [copyright text](https://github.com/postgres/postgres/blob/78bc85dd4455c302c345c550e0628a1522df108d/COPYRIGHT)
  is included under `LICENSES/`. The downloaded Zonky packages and their
  additional bundled libraries require platform-specific inventory.

### Downloaded PostgreSQL runtime archives

The [runtime archive inventory](supply-chain/postgres-runtime.json) records all
four PostgreSQL 15.16.0 JARs accepted by the downloader, independently hashed
against the pins in `vendor/pg-embed-local/src/pg_fetch.rs`. The inspection includes
native-library paths and symlink names inside the nested XZ tar archives.

| Platform | Native-library entries | License/notice-named entries (JAR and tar) | Additional library examples |
|----------|------------------------|--------------------------------------------|-----------------------------|
| Linux amd64 | 116 | 0 | OpenSSL 1.1, ICU, libxml2 |
| Windows amd64 | 143 | 0 | OpenSSL 3, ICU, libiconv, libintl, libxml2, zstd |
| macOS amd64 | 127 | 0 | OpenSSL 3, ICU, libiconv, libintl, Kerberos, lz4 |
| macOS arm64 | 127 | 0 | OpenSSL 3, ICU, libiconv, libintl, Kerberos, lz4 |

The name search includes LICENSE, COPYING, COPYRIGHT, NOTICE and AUTHORS
variants. A zero count does not establish that all copyright text is absent.
Library filenames also do not establish their exact source versions or license
terms. The additional native library notices, corresponding source and
redistribution terms (including potential LGPL obligations) need separate
review. Assess Olympus's runtime acquisition path and any redistribution of the
archives before offering commercial deployments.

Regenerate the evidence with `python scripts/inventory-postgres-runtime.py
--fetch` or `--archive-dir <directory>` using the exact Maven-named JARs. CI
checks that the committed evidence covers all current source pins with
`python scripts/inventory-postgres-runtime.py --check`.

The [font provenance](app/public-ui/public/fonts/PROVENANCE.md) records the
shipped font families, their per-file digests and embedded copyright and license
metadata. [LICENSE-OFL-1.1](LICENSES/LICENSE-OFL-1.1) carries the corresponding
notices and license text.

## Historical GPL-related dependencies

Earlier revisions carried Circom templates from `circomlib` and used the
Circom/snarkjs build toolchain. Their generated artifacts were consumed by the
then-current Rust Groth16 implementation. The toolkit and circuits were removed
under [ADR-0045](docs/adr/ADR-0045-leave-groth16.md).

Earlier revisions also linked GPL-3.0 `poseidon-rs@0.0.8` transitively through
`babyjubjub-rs@0.0.11`, even though the hot path used a different implementation.
The two crates and the corresponding Cargo license exception were removed.
The replacement Baby Jubjub and Poseidon implementations were subsequently
retired under ADR-0048. Historical redistribution obligations remain subject to
the applicable licenses of those revisions and require review.

RISC Zero still brings `risc0-groth16` and `ark-groth16` through the current
dependency graph. This is distinct from the retired first-party circuit stack.

## Generated distribution notice evidence

Each release/preview build target now collects source notices before Tauri
packaging. The generated resources are:

- `THIRD_PARTY_NOTICES.txt` — exact collected notice text, deduplicated by SHA-256
  while retaining a package-specific reference.
- `THIRD_PARTY_NOTICE_INVENTORY.json` — Cargo and installed pnpm identities,
  declared licenses, pinned source references, notice digests and open review
  items. It includes the desktop target's normal/build graph, canonicalization
  guest's lockfile union, WASM target and installed frontend production graph.
- `THIRD_PARTY_COVERED_SOURCES.zip` — the original Cargo registry source archives
  for identified MPL/LGPL dependencies, verified against Cargo.lock.

The collector uses source-package notice files first. For crates that omit
them it can use reviewed URLs and digests in
[scripts/third-party-notice-sources.json](scripts/third-party-notice-sources.json),
bound to the published crate's VCS revision. The notice sources include the
objc2 upstream [licensing discussion](https://github.com/madsmtm/objc2/blob/7b1abfd750a2cacaea71d6a56ecfb83cb7de560b/LICENSE.md),
which raises Apple SDK-derived redistribution questions. Those remain review
items, as do missing package notices and embedded native dependency notices.

Tagged production release builds refuse an inventory with open notice-review
items. Preview and manual builds retain the evidence and include the collected
files for review. This is a source dependency inventory; actual installer
payloads and system-library distributions still require inspection.

## Installer notice coverage

The existing `bundle.resources` glob in [tauri.conf.json](src-tauri/tauri.conf.json)
includes the following files:

| Packaged file | Source |
|---------------|--------|
| `LICENSE-APACHE-2.0` | Root [LICENSE](LICENSE) |
| `NOTICE-Olympus` | Root [NOTICE](NOTICE) |
| `LICENSE-pg-embed-MIT` | Vendored `vendor/pg-embed-local/LICENSE` |
| `LICENSE-ppv-lite86-MIT` | Vendored `vendor/ppv-lite86-patched/LICENSE-MIT` |
| `LICENSE-sigstore-root-signing-APACHE-2.0` | Sigstore root-signing repository LICENSE, commit `c9bda74ad2221f938f7d2e0295ca3aad2da710a8` |
| `LICENSE-POSTGRESQL-15.16` | PostgreSQL REL_15_16 COPYRIGHT, commit `78bc85dd4455c302c345c550e0628a1522df108d` |
| `LICENSE-OFL-1.1` | Font license and embedded font attribution |

The project and vendor copies are kept in sync by the license-header check.
The remaining per-dependency notices, applicable license texts, corresponding
source arrangements and platform-specific system and bundled library
obligations must be resolved against actual release contents before claiming
complete distribution compliance. A generic license text alone does not
supply the package's copyright attribution.

### Recording a reviewed notice item

`supply-chain/notice-signoffs.json` records decisions on open items in
`THIRD_PARTY_NOTICE_INVENTORY.json`. A tagged release build fails while any item
has no matching sign-off. Each entry has exactly these fields:

| Field | Value |
|-------|-------|
| `target` | Release target triple the decision covers |
| `package` | `ecosystem:name@version`, for example `npm:sample@1.0.0` |
| `review` | The open item's text, copied exactly from the inventory |
| `evidence_sha256` | The package's `evidence_sha256` from that target's inventory |
| `decision` | Short public statement of the outcome |
| `reviewer` | Who made the decision |
| `date` | Decision date, `YYYY-MM-DD` |
| `reference` | Pointer to the review record |

The digest covers the declared license, source, package hashes, collected
notices, dependency graphs and bundled source name. A change to any of them
reopens the item. A source archive that is missing or fails its checksum cannot
be signed off. The inventory keeps the original item and adds the decision's
date and reference; it ships in the installer.

This file is public: keep privileged legal advice out of it and use `reference`
to point to it. The collector checks that an entry matches, not that the
decision is legally sound. Changes under `supply-chain/` require an owner's
approving review under the gate-integrity check.

### Actual installer payload evidence

The release and preview build jobs inventory their installer payloads after
packaging with `scripts/inventory-installer-contents.py`. The per-target
`installer-inventory-*` CI artifacts contain installer SHA-256 digests, native
library filenames, notice filenames, and missing or unreadable coverage. The
MSI inspection reads the Windows Installer File table without installing it.
The Linux build also records actual build-host dynamic linkage, installed
package and source-package versions, and available package copyright texts.

Tagged releases require successful payload listings, the expected notice
filenames and, on Linux, an owning package and copyright file for every
dynamically linked library. In `.app.tar.gz`, `.deb`, `.AppImage` and `.dmg`
payloads, each required notice must also be a regular file whose SHA-256 matches
the source or generated file. MSI, NSIS and RPM payloads are checked by filename
only, and the inventory labels their notice contents as unverified. Preview
builds retain any inspection gaps for review. These checks and build-host
linkage are limited evidence: review the notice
contents, covered-source arrangements, native dependency licensing, and
differences between the build host and the final payload before distribution.

As a historical comparison, the SHA-256-verified `preview-v0.10.0-rc.4`
Windows MSI (`d4c0479c6ee0ec495a5b0e43a2b488cd812f77a85cc66344891fd3aa2ac04886`)
contained `LICENSE-OFL-1.1` in its File table and lacked the five additional
notice filenames that the current source expects. A new build is required to
validate the current packaging changes.

## Verification

- Run `cargo deny check licenses` for the applicable Cargo build roots, as in CI.
- Review the matching CycloneDX inventory and its declared licenses.
- Inspect actual release assets, including the notice resources, downloaded
  dependencies and native libraries.
- Run the release provenance scripts described in
  [Release provenance](docs/reference/release-provenance.md). Level 3 checks SBOM and
  installer attestations, and does not certify license completeness.
