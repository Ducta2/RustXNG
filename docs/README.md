# Documentation index

RustXNG's docs are organized by purpose. Start with the root [README.md](../README.md)
for a quick start, then use this index.

## Stability, architecture and operations

- [STABILITY.md](STABILITY.md): the v1.0.0 public contract freeze (HTTP API, MCP tools, CLI, settings schema, index schema v4), SemVer and deprecation policy
- [ARCHITECTURE.md](ARCHITECTURE.md): request flow, query understanding, adaptive routing, hybrid ranking, local index, crawler, content intelligence, research/evidence, trust and SSRF boundaries
- [OPERATIONS.md](OPERATIONS.md): deployment, security checklist, monitoring, index runbook, graceful shutdown, disaster recovery, building and releasing without GitHub
- [SUPPORT.md](SUPPORT.md): platform and runtime support matrix (what is locally verified vs CI/release verified)
- [CLI.md](CLI.md): full reference for `rustxng`, `rustxng-index`, `rustxng-wikidump` — flags, profiles, environment variables, exit codes
- [MIGRATION.md](MIGRATION.md): upgrading from 0.x (0.40–0.70) to 1.0.0

## Deployment

- [../deploy/README.md](../deploy/README.md): Docker Compose, single container, systemd, Kubernetes and reverse-proxy quickstart

## Setup and usage

- [AGENT-SETUP.md](AGENT-SETUP.md): install and run for AI agents (release binary, verification, startup)
- [FAQ.md](FAQ.md): frequently asked questions and constraints
- [COMPATIBILITY.md](COMPATIBILITY.md): SearXNG compatibility range, extension parameters, verification
- [RDSH.md](RDSH.md): configuration for use from rdsh
- [OBSERVABILITY.md](OBSERVABILITY.md): `/metrics` series, engine health, alert examples, `/healthz` vs `/readyz`
- [DEPENDENCIES.md](DEPENDENCIES.md): dependency licenses, prohibitions and source checks (`deny.toml`)
- [LIGHTWEIGHT.md](LIGHTWEIGHT.md): default build and optional database engines

## Search and indexing

- [LOCAL-INDEX.md](LOCAL-INDEX.md): building, scheduling, searching and evaluating the local crawl index (schema v4)
- [WIKIPEDIA-INDEX.md](WIKIPEDIA-INDEX.md): importing a Wikipedia dump index
- [SEALQA.md](SEALQA.md): offline evaluation with SealQA
- [ACCURACY.md](ACCURACY.md): accuracy caveats

## Providers

- [PROVIDERS.md](PROVIDERS.md): enabled search sources and verified conditions
- [CLEAN-PROFILE.md](CLEAN-PROFILE.md): the no-external-search configuration
- [provider-policy.json](provider-policy.json) / [provider-review-pending.json](provider-review-pending.json): machine-readable ledgers
- [audit/](audit/): raw audit records

## API and agents

- [openapi.yaml](openapi.yaml): the JSON API spec (`tools/test_openapi.py` detects drift from the code)
- [CONTENT-API.md](CONTENT-API.md): `/map`, `/extract`, `/scrape`, `/crawl`, `/mcp`
- [CTI.md](CTI.md): opt-in threat-intelligence collector (`/cti/extract`, STIX 2.1, Wazuh, scheduled targets)
- [AGENT-OUTPUT.md](AGENT-OUTPUT.md): MCP output contract, token budgets, content-trust notice
- [BENCHMARK-MULTILINGUAL.md](BENCHMARK-MULTILINGUAL.md): multilingual quality set and how to run it
- [RANKING-QUALITY.md](RANKING-QUALITY.md): ranking terms, dedup changes, offline regression

## Performance and evaluation

- [BENCHMARK.md](BENCHMARK.md): past measurements and current CI scope
- [PERFORMANCE-2026-11-05.md](PERFORMANCE-2026-11-05.md): measurements during the standard-profile review
- [engineering/PERFORMANCE.md](engineering/PERFORMANCE.md): measurements from 2026-11-16 on (startup, memory, index, extraction)

## Development and engineering records

- [../CONTRIBUTING.md](../CONTRIBUTING.md): how to contribute
- [engineering/CURRENT_STATE.md](engineering/CURRENT_STATE.md): current version, endpoints, verification results
- [engineering/ROADMAP.md](engineering/ROADMAP.md): the v0.40.0–v1.0.0 roadmap and milestone criteria
- [engineering/SSRF-MATRIX.md](engineering/SSRF-MATRIX.md): destination and redirect validation per outbound path
- [engineering/DECISIONS.md](engineering/DECISIONS.md): design decisions (ADRs)
- [engineering/RISKS.md](engineering/RISKS.md): open items and tracking
- [engineering/AUDIT.md](engineering/AUDIT.md): engineering audit records
- [engineering/final-audit/](engineering/final-audit/): past snapshots for independent auditors

## Porting records

- [PORTING.md](PORTING.md): porting policy and differences
- [PORT-MIGRATION.md](PORT-MIGRATION.md): configuration migration
- [COVERAGE.md](COVERAGE.md): engine coverage
- [RELEASING.md](RELEASING.md): release procedure
