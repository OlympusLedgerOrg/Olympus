# Supply-chain exemption rationale

`cargo vet fmt` canonicalizes `config.toml` and does not preserve comments.
This companion ledger records the rationale for exemptions that intentionally
remain unaudited.

| Crate | Version | Rationale |
|---|---:|---|
| `ntapi` | 0.4.3 | Audit deferred for this unsafe Windows FFI/Franken-C pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26. |
| `objc2-io-kit` | 0.3.2 | Audit deferred for this unsafe Apple I/O Kit FFI pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26. |
| `sysinfo` | 0.40.4 | Audit deferred for this unsafe cross-platform FFI/Franken-C pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26 (for 0.40.3; the 0.40.4 patch release is covered by the CI RustSec advisory check). |
| `ml-dsa` | 0.1.2 | RustCrypto FIPS 204 implementation behind `olympus-crypto`'s opt-in `ml-dsa` feature (ADR-0035). Not source-audited by Olympus; no default build compiles it. RustSec advisory-db (checked 2026-11-30 at commit `8cfccd2`) lists one advisory, RUSTSEC-2025-0144 (CVE-2026-22705, GHSA-hcp2-x6j4-29j7; a decomposition timing side-channel), patched in `>= 0.1.0-rc.3`, so 0.1.2 is not affected. An audit is a precondition for treating the hybrid suite as non-experimental. |
| `module-lattice` | 0.2.4 | Lattice arithmetic used only by `ml-dsa` 0.1.2; same opt-in status as `ml-dsa`. RustSec advisory-db lists no advisory for it (checked 2026-11-30 at commit `8cfccd2`). |
