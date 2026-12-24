# Olympus documentation

Start with the row that fits you, then use the full index below. The overview
documents sit at the top of this folder; how-to guides are in [`guides/`](guides/),
formats and reference material in [`reference/`](reference/), and governance and
grants in [`project/`](project/).

> Want the one-page overview instead? <https://olympusledgerorg.github.io/Olympus/>.
> GitHub Pages serves it from this folder ([`index.html`](index.html));
> [landing-page.md](landing-page.md) explains what it claims and how it is published.

## Start here

| I am…                                   | Read                                                                                                                                             |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| New to Olympus                          | [Executive summary](executive-summary.md) → [Quick start](guides/quickstart.md) → [Threat model](threat-model.md)                                       |
| Proving what is in a training dataset   | [Dataset provenance](reference/dataset-provenance.md) → [Dataset quickstart](guides/dataset-quickstart.md) → [EU AI Act crosswalk](compliance/eu-ai-act-mapping.md) |
| Verifying a proof for court             | [Evidence pack](reference/court-evidence.md) → [Checkpoint history](reference/checkpoint-history.md)                                                                 |
| Running a node                          | [Quick start](guides/quickstart.md) → [Headless node](guides/headless-node.md) → [Federation runbook](guides/federation.md)                                          |
| Contributing code                       | [../CONTRIBUTING.md](../CONTRIBUTING.md) → [Development guide](guides/development.md) → [Architecture](architecture.md) → [../AGENTS.md](../AGENTS.md) |
| Auditing the protocol                   | [Threat model](threat-model.md) → [Architecture](architecture.md) → [ADRs](adr/README.md) → [Audits](audits/README.md)                          |
| Reviewing a grant                       | [GRANTS.md](project/GRANTS.md) → [DEMO.md](guides/DEMO.md) → [Roadmap](ROADMAP.md)                                                                              |

## Full index

### Overview

| Document                                     | What it covers                                               |
| -------------------------------------------- | ------------------------------------------------------------ |
| [executive-summary.md](executive-summary.md) | What Olympus is and why                                      |
| [architecture.md](architecture.md)           | How the system is built, end to end                          |
| [threat-model.md](threat-model.md)           | Adversaries, mitigations and limits                          |
| [ROADMAP.md](ROADMAP.md)                     | Direction and v1.0 milestones                                |
| [landing-page.md](landing-page.md)           | What the public landing page claims, and how Pages serves it |

### Guides

| Document                                         | What it covers                                     |
| ------------------------------------------------ | -------------------------------------------------- |
| [quickstart.md](guides/quickstart.md)                   | Install or build from source                       |
| [development.md](guides/development.md)                 | Day-to-day development: tests, lint, feature runs  |
| [ONBOARDING.md](guides/ONBOARDING.md)                   | Dev environment and a first contribution           |
| [DEMO.md](guides/DEMO.md)                               | Desktop commit and verify walkthrough              |
| [dataset-quickstart.md](guides/dataset-quickstart.md)   | Commit and prove a dataset manifest                |
| [headless-node.md](guides/headless-node.md)             | Running a node without the desktop app (pre-v1)    |
| [federation.md](guides/federation.md)                   | Multi-node federation over Tor                     |
| [sbt-deployment.md](guides/sbt-deployment.md)           | Issuing and verifying credentials                  |
| [key-rotation.md](guides/key-rotation.md)               | Rotating signing keys and secrets                  |
| [backup-restore.md](guides/backup-restore.md)           | Backup inventory, restore order and loss scenarios |
| [incident-response.md](guides/incident-response.md)     | Leaked keys, bad releases, compromised accounts    |
| [../clients/cli/README.md](../clients/cli/README.md) | The `olympus` dataset CLI                      |

### Reference

| Document                                                       | What it covers                                            |
| -------------------------------------------------------------- | --------------------------------------------------------- |
| [court-evidence.md](reference/court-evidence.md)                         | Verifying bundles without trusting an operator            |
| [dataset-provenance.md](reference/dataset-provenance.md)                 | What Olympus proves about a dataset, and what it does not |
| [compliance/eu-ai-act-mapping.md](compliance/eu-ai-act-mapping.md) | Committed fields mapped to AI Act duties              |
| [checkpoint-bundle-schema.md](reference/checkpoint-bundle-schema.md)     | The checkpoint `bundle.json` format                       |
| [checkpoint-history.md](reference/checkpoint-history.md)                 | Published checkpoints and Bitcoin time, checked offline   |
| [proof-bundle-v1.md](reference/proof-bundle-v1.md)                       | The retired v1 proof bundle, for reading old files        |
| [federation-quorum-credentials.md](reference/federation-quorum-credentials.md) | M-of-N federation quorum credentials                |
| [external-postgresql-roles.md](reference/external-postgresql-roles.md)   | Role contract for an external PostgreSQL                  |
| [release-channels.md](reference/release-channels.md)                     | The `preview` release channel's design                    |
| [release-provenance.md](reference/release-provenance.md)                 | Checksums, attestations, SBOMs and how to verify them     |
| [supply-chain-vetting.md](reference/supply-chain-vetting.md)             | Dependency review baseline                                |
| [c2pa-bridge.md](reference/c2pa-bridge.md)                               | C2PA import and export boundaries                         |
| [coverage.md](reference/coverage.md)                                     | Test coverage measurement                                 |
| [benchmarks/manifest-throughput.md](benchmarks/manifest-throughput.md) | What a large manifest commit and proof cost |
| [benchmarks/perf-baseline.md](benchmarks/perf-baseline.md) | The scheduled hot-path performance baseline |
| [benchmarks/slh-dsa-parameter-sets.md](benchmarks/slh-dsa-parameter-sets.md) | SLH-DSA 192s vs 256s sizes |

### Decisions and proposals

| Folder                       | What it holds                                         |
| ---------------------------- | ----------------------------------------------------- |
| [adr/](adr/README.md)        | Architecture decisions, with status                   |
| [rfcs/](rfcs/README.md)      | Proposals under discussion before they become ADRs    |
| [plans/](plans/README.md)    | Implementation plans for in-flight work               |
| [audits/](audits/README.md)  | Security audit reports and external audit scopes      |

### Project

| Document                                                                            | What it covers                         |
| ----------------------------------------------------------------------------------- | -------------------------------------- |
| [governance.md](project/governance.md)                                                      | How decisions are made                 |
| [MAINTAINERS.md](project/MAINTAINERS.md)                                                    | Roles and the contributor ladder       |
| [GRANTS.md](project/GRANTS.md)                                                              | Grant brief and reviewer framing       |
| [grants/otf_iff_2026_07_reviewer_packet.md](grants/otf_iff_2026_07_reviewer_packet.md) | OTF IFF reviewer packet (July 2026) |
| [grants/watauga_county_pilot_2026.md](grants/watauga_county_pilot_2026.md)          | Public-records pilot concept           |
| [../SECURITY.md](../SECURITY.md)                                                    | Coordinated vulnerability disclosure   |

v1.0 readiness is tracked in [issue #1079](https://github.com/OlympusLedgerOrg/Olympus/issues/1079).
