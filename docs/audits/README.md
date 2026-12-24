# Security audits

Point-in-time reports. Each one is frozen at its audit date and is not updated
when the code changes; a later round supersedes an earlier one.

| Report | Date | Scope |
| --- | --- | --- |
| [Tauri fork review](2026-12-19-tauri-fork-review.md) | 2026-12-19 | `OlympusLedgerOrg/tauri` at `4be4382` vs upstream; pin check. |
| [V7 (pre-launch, read-only)](2026-11-22-security-audit-report-v7.md) | 2026-11-22 | Latest pass; static reading of `8e87af0f`. |
| [V6 ("Fable")](2026-07-26-security-audit-report-v6.md) | Jul–Aug 2026 | Consolidated audit; supersedes V5. |
| [V6 audit plan](2026-07-26-v6-fable-audit-plan.md) | 2026-07-26 | Plan that produced V6; executed. |
| [Adversarial remediation](2026-07-22-adversarial-audit-remediation.md) | 2026-07-22 | Pre-release hardening record. |
| [ADR code re-verification](2026-06-30-accepted-adr-code-reverification.md) | 2026-06-30 | Accepted ADRs checked against the code. |
| [Red-team: Mythos](2026-06-22-red-team-mythos.md) | 2026-06-22 | Adversarial, whole-system. |
| [Red-team: full audit](2026-06-13-red-team-full-audit.md) | 2026-06-13 | Seven attack surfaces. |
| [Build and supply chain](2026-05-29-build-supply-chain.md) | 2026-05-29 | Build and dependency audit. |
| [Axum API surface](2026-05-25-axum-api-surface.md) | 2026-05-25 | HTTP API surface. |
| [Frontend](2026-05-25-frontend.md) | 2026-05-25 | `app/public-ui/`. |
| [Tauri IPC](2026-05-25-tauri-ipc.md) | 2026-05-25 | Tauri command surface. |
| [ZK, anchoring, federation](2026-05-25-zk-anchoring-federation.md) | 2026-05-25 | Crypto, anchoring, federation. |
| [Federation, ingest, verifiers](2026-04-19-federation-ingest-verifiers.md) | 2026-04-19 | Quorum, parser provenance, cross-language parity. |
| [External audit scope: core](core-external-audit-scope.md) | — | Draft scope brief; no auditor engaged. |
| [External audit scope: dataset manifests](manifest-external-audit-scope.md) | — | Scope brief; engagement pending. |

Earlier rounds are frozen. V5 is in [`archive/`](archive/SECURITY_AUDIT_REPORT_V5.md);
V1–V4 were removed from the tree and are in git history. Frozen reports are never
edited, so links inside them to V1–V4 resolve only in git history.
