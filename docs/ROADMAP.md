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

Detailed implemented capability is documented in:

```text
README.md
docs/plugins/README.md
docs/plugins/core-*.md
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

```text
1. Align roadmap and plugin docs with the first-party domain plugin boundary plan.
2. Add initial first-party domain plugin boundaries for network registries and MAC/OUI work.
3. Keep URL, email-header, and security-header chains recipe-level until registered workflows or output helpers are needed.
4. Defer smoke selectors until plugin paths exist, then add core/plugin-scoped smoke selection backed by declarative plugin smoke manifests.
```

Sequence rule:

```text
recipes explain workflows
registered workflows before arbitrary DAGs
workflow CLI before REST/web/MCP adapters
local-only workflows before network enrichment
```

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

Manual review chains also exist for URL structure review, email header review, and HTTP security header review. They remain recipe-level chains until a registered workflow or output helper is needed.

## Near-term candidates

These are candidates for the next small PR stacks after the active sequence starts.

```text
add network-registries plugin boundary
add mac-oui plugin boundary
migrate ASN and prefix parsers into the network-registries boundary when implementation is ready
parse MAC address lists
parse OUI registry snapshots
normalize OUI registry snapshots
normalize network registry snapshots
lookup MAC vendor from local registry
lookup IP prefix membership from local registry
lookup ASN membership from local registry
prefix_membership_review
asn_cluster_iocs
asn_denylist_review
```

## Workflow backlog

```text
phishing_review
ai_workflow_review
domain_security_review
typosquat_review
vulnerability_prioritization
asn_cluster_iocs
asn_denylist_review
local_mac_vendor_lookup
prefix_membership_review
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
add network-registries plugin boundary
add mac-oui plugin boundary
migrate ASN and prefix parsers to network-registries when implementation is ready
parse RIR WHOIS text
parse MAC address lists
parse OUI registry snapshots
normalize network registry snapshots
normalize OUI registry snapshots
lookup MAC vendor from local registry
lookup IP prefix membership from local registry
lookup ASN membership from local registry
prefix_membership_review
asn_cluster_iocs
asn_denylist_review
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

Current first-party plugin split direction:

```text
plugin-network-registries
plugin-mac-oui
plugin-browser-extension
plugin-scanner-normalize
plugin-url-triage
plugin-email
plugin-certificates
plugin-packages
plugin-sbom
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
plugin manifest schema and loader
plugin install/search/update commands
third-party plugin execution
plugin quality labels
profiles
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

Before REST API, MCP, hosted mode, plugin manifest loading, third-party plugins, persistence, or network-capable enrichment, satisfy:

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
