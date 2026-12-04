# Supply-chain exemption rationale

`cargo vet fmt` canonicalizes `config.toml` and does not preserve comments.
This companion ledger records the rationale for exemptions that intentionally
remain unaudited.

| Crate | Version | Rationale |
|---|---:|---|
| `ntapi` | 0.4.3 | Audit deferred for this unsafe Windows FFI/Franken-C pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26. |
| `objc2-io-kit` | 0.3.2 | Audit deferred for this unsafe Apple I/O Kit FFI pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26. |
| `sysinfo` | 0.40.4 | Audit deferred for this unsafe cross-platform FFI/Franken-C pin. It remains trusted without a source audit because the GitHub Advisory Database reported no advisories when rechecked on 2026-07-26 (for 0.40.3; the 0.40.4 patch release is covered by the CI RustSec advisory check). |
| `slh-dsa` | 0.2.0-rc.5 | RustCrypto FIPS 205 implementation behind `olympus-crypto`'s opt-in `slh-dsa` feature (ADR-0035, ADR-0046). A pre-1.0 release candidate, pinned to the exact version because a patch bump could change behaviour; it depends on the current RustCrypto generation (digest/sha2/sha3 0.11, signature 3) that `ed25519-dalek` 3 already uses, where 0.1.0 depends on the previous one. Not source-audited by Olympus; no default build compiles it. RustSec advisory-db was not checked when this exemption was written, so the CI advisory check is the only coverage until it is. An audit is a precondition for treating the hybrid suite as non-experimental. |
| `sha3` | 0.11.0 | Keccak-based hashes used only by `slh-dsa` 0.2.0-rc.5 (the SHAKE parameter sets); same opt-in status as `slh-dsa`. RustSec advisory-db was not checked when this exemption was written. |
