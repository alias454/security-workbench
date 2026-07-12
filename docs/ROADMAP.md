# Roadmap

This file tracks open engineering work and sequencing. Completed capability behavior belongs in `README.md`, `docs/plugins/README.md`, and the owning `docs/plugins/*.md` file. When work lands, update those docs and reshape this roadmap around the remaining work.

Current baseline:

```text
CLI skill and workflow runners
local-only runtime policy and safe input handling
core transform/parser/reviewer/scoring/output plugins
registered browser-extension, static-analysis triage, certificate, JWT, SBOM, package-manifest, and lockfile review workflows
stable workflow definition validation
full smoke, source audit, and Semgrep validation
```

Detailed implemented capability and user navigation are documented in:

```text
README.md
docs/USE_CASES.md
docs/recipes/README.md
docs/plugins/README.md
docs/plugins/core-*.md
docs/plugins/plugin-*.md
docs/SECURITY_MODEL.md
```

Verified gate:

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```

## Active sequence

Current active phase: First-party Plugin Family Extraction.

```text
1. Extract the browser-extension domain plugin boundary.
2. Extract scanner normalization.
3. Consolidate local registry capabilities behind the approved plugin boundary.
4. Extract URL triage.
5. Extract email review.
6. Extract certificate review.
7. Extract package review.
8. Extract SBOM review.
9. Add the remaining approved local-only capabilities in tracked order: RIR WHOIS parsing, phishing signal review, AI workflow review, Notion Markdown export, and vulnerability intake.
```

Sequence rule:

```text
follow existing plugin package, manifest, fixture, test, smoke, and documentation patterns
keep each plugin family PR narrow and reviewable
preserve shared primitives in core packages instead of duplicating helpers
keep local-only behavior before network enrichment
keep dynamic loading, external installation, persistence, API, web, and MCP deferred
```

Plugin Discovery and Local Control is complete: bounded workspace discovery, plugin list/describe, quality labels, deterministic `default`/`minimal` profiles, per-invocation enable/disable controls, filtered skill/workflow registration, and existing-doc consolidation are implemented. Plugin code remains statically imported and discovered entrypoints are never dynamically loaded.

## Workflow runner

The current runner supports narrow registered workflows, not general pipeline/DAG execution.

Current registered workflows:

```text
browser_extension_review
static_analysis_triage
certificate_review
jwt_review
sbom_review
package_manifest_review
lockfile_review
```

Later pipeline support should add broader skill input/output schema validation, additional workflow fixtures, and more golden-output coverage.

Manual review chains also exist for URL structure review, email header review, HTTP security header review, and local network registry review. They remain recipe-level chains until a registered workflow or output helper is needed.

## Near-term candidates

Begin the approved first-party plugin family work in this order:

```text
browser extension
scanner normalization
local registries
URL triage
email
certificates
packages
SBOM
```

After the family extraction lane, continue with the approved local-only RIR WHOIS, phishing signal, AI workflow, Notion Markdown export, and vulnerability-intake work. Do not pull network/provider enrichment into these PRs.

## Workflow backlog

```text
phishing_review
ai_workflow_review
domain_security_review
typosquat_review
vulnerability_prioritization
vuln_feed_infra_cluster
notion_export_markdown
```

## Scanner/static-analysis lane

Purpose: connect normalized scanner output to evidence-backed triage flows without scanner-specific review/finding forks.

Candidate work:

```text
expand static-analysis triage across scanner-native formats
```

Keep tool-specific parsing separate from prioritization and finding generation.

## Network registries and MAC/OUI lane

Purpose: split local infrastructure registry work into first-party domain plugin boundaries while preserving offline/control-owned behavior.

Candidate work:

```text
parse RIR WHOIS text
```

Boundary:

```text
Parsers normalize local artifacts only.
Local registry lookup means user-supplied/control-owned registry data, not live enrichment.
No live ASN/BGP/RIR/RDAP/DNS/MAC vendor lookups in parsers.
No reputation claims.
No malicious/benign ASN conclusions.
```

## Network enrichment lane

Network/provider enrichment is deferred until disclosure, policy, audit, and adapter labeling are ready.

Candidate work:

```text
DNS lookup
RDAP lookup
certificate transparency lookup
URLhaus lookup
CVE lookup
OSV lookup
GHSA lookup
EPSS lookup
CISA KEV lookup
MITRE ATT&CK lookup
package registry lookup
GitHub repository metadata lookup
IP/domain/ASN enrichment
RPKI status enrichment
```

## First-party plugin boundary plan

Current first-party domain plugin boundaries:

```text
plugin-network-registries
plugin-mac-oui
```

Approved extraction sequence from current core packages:

```text
plugin-browser-extension
plugin-scanner-normalize
plugin-local-registries
plugin-url-triage
plugin-email
plugin-certificates
plugin-packages
plugin-sbom
```

Approved later local plugin candidates:

```text
plugin-vulnerability-intake
plugin-ai-agent
plugin-notion
```

Future infrastructure/IaC plugin families:

```text
plugin-infrastructure-intel
plugin-cloudformation
plugin-kubernetes
plugin-terraform
plugin-iam-policy
```

External plugin support should eventually include an example plugin repository/template and visible trust/quality signals, but arbitrary third-party plugin execution remains deferred until manifest validation, policy enforcement, audit metadata, and exposure controls are ready.

## Deferred platform capabilities

Runtime and plugin system:

```text
dynamic plugin loader
plugin install/search/update commands
third-party plugin execution
persisted plugin configuration
full input/output schema validation
structured local audit/run metadata
```

REST API:

```text
shared-runtime API adapter
health and discovery endpoints
skill run endpoint
workflow run endpoint
```

Local web UI:

```text
workflow selection
artifact paste/upload
structured result viewer
evidence and signal drill-down
risk and finding preview
Markdown/JSON export
run history
network/disclosure indicators
```

MCP and agent safety:

```text
MCP server over stable workflows
tool allowlist
network lookup approval model
artifact size limits
explicit persistence flags
safe logging and redaction defaults
structured refusal/error responses
agent-triggered run audit metadata
no destructive actions in initial MCP release
```

Community and release hardening:

```text
plugin contribution guide
skill and pipeline templates
enrichment/scoring/exporter templates
fixture and golden-output guidance
self-contained plugin fixtures for releasable plugin packages
issue and pull request templates
release automation
Docker image and local Docker Compose
signed/checksummed release artifacts where practical
example plugin repository/template
plugin validation GitHub Action as a future quality signal
expanded use-case and recipe documentation
documentation site or expanded docs index
screenshots/demo data
```

Persistence and audit:

```text
SQLite-backed local store
artifacts
runs
findings
saved pipelines
enrichment cache
audit log
```

CI note:

```text
Prefer CircleCI or explicit container image when added.
Gate: pnpm install --frozen-lockfile, pnpm build, pnpm test, pnpm typecheck:test, full smoke.
Avoid self-hosted CI for public PRs unless runner isolation is reviewed.
```

## Release blockers before API/MCP/plugin loading

Before REST API, MCP, hosted mode, dynamic or third-party plugin loading, persistence, or network-capable enrichment, satisfy:

```text
shared runtime path for all adapters
fail-closed exposure metadata behavior
policy enforcement for network, filesystem, persistence, and external binaries
broader skill and workflow input/output schema validation
redaction-safe logs and outputs
bounded artifact handling per adapter
audit metadata for runs
clear external disclosure model
updated docs/SECURITY_MODEL.md
```
