# Security Workbench

Security Workbench is a CLI workbench for repeatable security artifact tasks: parse, transform, normalize, review, and export.

Security Workbench is intended to grow from a CLI workbench into a shared runtime for evidence-backed skills and registered workflows. Future adapters such as REST API, local web UI, and MCP should reuse that runtime path rather than becoming separate analysis engines.

The current build is intentionally local and deterministic. Routine artifacts such as encoded blobs, URLs, headers, JSON, CSV, YAML, Dockerfiles, GitHub Actions workflows, scanner outputs, JWTs, and manifests should be parsed and normalized before deciding whether AI or external enrichment is needed.

```text
artifact or text blob
  → parse / transform
  → extract useful structure
  → review supported signals
  → score review attention
  → generate draft finding output
```

## Current status

Implemented:

```text
TypeScript monorepo
pnpm workspace
packages/schemas
packages/core
plugins/core-utilities
plugins/core-parsers
plugins/plugin-network-registries
plugins/plugin-mac-oui
plugins/core-reviewers
plugins/core-scoring
plugins/core-output
apps/cli
single-skill registry and runner
registered workflow registry and runner
workflow definition validation
CLI workflows list / run
runtime policy enforcement
safe bounded --input-file handling
runtime redaction helpers
shared safe pretty-output rendering
first-party workflow display models
fixture-backed smoke script
```

Current interface:

```text
CLI only
```

Not implemented yet:

```text
plugin manifest loader
plugin install commands
external enrichment
REST API
web UI
MCP server
local persistence
```

## Install

Install dependencies:

```bash
pnpm install
```

Install the local checkout as the `security-workbench` CLI command:

```bash
pnpm cli:install-local
```

For development without installing the global command, use the repo-local shortcut:

```bash
pnpm sw workflows list --format table
```

## Common commands

Discovery:

```bash
security-workbench help
security-workbench list
security-workbench skills help
security-workbench workflows help
```

Skills and workflows:

```bash
security-workbench skills list
security-workbench skills describe parse_sarif
security-workbench skills run json_parse --input '{"ok":true}'
security-workbench workflows list --format table
security-workbench workflows run browser_extension_review --input-file fixtures/browser-extension/manifest-v2-broad-hosts.json --format pretty
security-workbench workflows run static_analysis_triage --input-file fixtures/sarif/codeql-results.sarif --format pretty
security-workbench workflows run certificate_review --input-file fixtures/certificates/example-cert.pem --format pretty
security-workbench workflows run jwt_review --input-file fixtures/jwt/alg-none.jwt --format pretty
security-workbench workflows run sbom_review --input-file fixtures/sbom/cyclonedx.json --format pretty
security-workbench workflows run package_manifest_review --input-file fixtures/package-json/basic-package.json --format pretty
security-workbench workflows run lockfile_review --input-file fixtures/lockfiles/package-lock.json --format pretty
```

Fixture examples run from the repo root:

```bash
security-workbench skills run parse_sarif --input-file fixtures/sarif/codeql-results.sarif --format pretty
security-workbench skills run parse_trufflehog_ndjson --input-file fixtures/trufflehog/git-results.ndjson --format pretty
security-workbench skills run parse_semgrep_json --input-file fixtures/scanners/semgrep-results.json --format pretty
security-workbench skills run parse_checkov_json --input-file fixtures/scanners/checkov-results.json --format pretty
security-workbench skills run parse_grype_json --input-file fixtures/scanners/grype-results.json --format pretty
security-workbench skills run parse_semgrep_json --input-file fixtures/scanners/semgrep-results.json > /tmp/semgrep.parsed.json
security-workbench skills run normalize_scanner_results --input-file /tmp/semgrep.parsed.json --format pretty
security-workbench skills run normalize_scanner_results --input-file /tmp/semgrep.parsed.json > /tmp/semgrep.normalized.json
security-workbench skills run dedupe_scanner_results --input-file /tmp/semgrep.normalized.json > /tmp/semgrep.deduped.json
security-workbench skills run scanner_summary --input-file /tmp/semgrep.deduped.json --format pretty
security-workbench skills run parse_pem_certificate --input-file fixtures/certificates/example-cert.pem --format pretty
security-workbench skills run parse_pem_certificate --input-file fixtures/certificates/example-cert.pem > /tmp/certificate.parsed.json
security-workbench skills run review_certificate --input-file /tmp/certificate.parsed.json --format pretty
security-workbench skills run parse_jwt --input-file fixtures/jwt/alg-none.jwt > /tmp/jwt.parsed.json
security-workbench skills run review_jwt --input-file /tmp/jwt.parsed.json --format pretty
security-workbench skills run parse_sbom --input-file fixtures/sbom/cyclonedx.json > /tmp/sbom.parsed.json
security-workbench skills run review_sbom --input-file /tmp/sbom.parsed.json --format pretty
security-workbench skills run parse_lockfiles --input-file fixtures/lockfiles/package-lock.json > /tmp/lockfile.parsed.json
security-workbench skills run review_package --input-file /tmp/lockfile.parsed.json --format pretty
security-workbench skills run parse_package_json --input-file fixtures/package-json/basic-package.json > /tmp/package.parsed.json
security-workbench skills run review_package --input-file /tmp/package.parsed.json --format pretty
security-workbench skills run parse_email_headers --input-file fixtures/email/auth-results-headers.txt > /tmp/email-headers.parsed.json
security-workbench skills run review_email_header --input-file /tmp/email-headers.parsed.json --format pretty
security-workbench skills run parse_http_headers --input-file fixtures/http-headers/security-headers.txt > /tmp/http-headers.parsed.json
security-workbench skills run review_security_headers --input-file /tmp/http-headers.parsed.json --format pretty
security-workbench skills run normalize_indicators --input-file fixtures/iocs/defanged-indicators.txt --format pretty
security-workbench skills run extract_defanged_urls --input-file fixtures/iocs/defanged-indicators.txt --format pretty
security-workbench skills run extract_defanged_urls --input-file fixtures/iocs/defanged-indicators.txt > /tmp/urls.extracted.json
security-workbench skills run review_url --input-file /tmp/urls.extracted.json --format pretty
security-workbench skills run parse_browser_extension_manifest --input-file fixtures/browser-extension/manifest-v3-basic.json --format pretty
security-workbench skills run parse_ip_prefix_list --input-file fixtures/ip-prefixes/mixed-prefixes.txt --format pretty
security-workbench skills run parse_asn_list --input-file fixtures/asn/asn-list.txt --format pretty
security-workbench skills run parse_asn_allow_deny_list --input-file fixtures/asn/asn-allow-deny-list.txt --format pretty
security-workbench skills run parse_asn_observations --input-file fixtures/asn/asn-observations.txt --format pretty
security-workbench skills run parse_bgp_prefix_table --input-file fixtures/asn/bgp-prefix-table.txt --format pretty
security-workbench skills run parse_rir_delegated_stats --input-file fixtures/asn/rir-delegated-stats.txt --format pretty
security-workbench skills run parse_routeviews_prefix2as_snapshot --input-file fixtures/asn/routeviews-prefix2as-snapshot.txt --format pretty
security-workbench skills run normalize_network_registry_snapshot --input-file fixtures/asn/network-registry-snapshot.json --format pretty
security-workbench skills run lookup_ip_prefix_membership_local --input-file fixtures/asn/network-registry-ip-lookup-input.json --format pretty
security-workbench skills run lookup_ip_prefix_membership_local --input-file fixtures/asn/network-registry-ip-lookup-input.json > /tmp/ip-prefix-membership.lookup.json
security-workbench skills run review_prefix_membership --input-file /tmp/ip-prefix-membership.lookup.json --format pretty
security-workbench skills run lookup_asn_membership_local --input-file fixtures/asn/network-registry-asn-lookup-input.json --format pretty
security-workbench skills run lookup_asn_membership_local --input-file fixtures/asn/network-registry-asn-lookup-input.json > /tmp/asn-membership.lookup.json
security-workbench skills run review_asn_membership --input-file /tmp/asn-membership.lookup.json --format pretty
security-workbench skills run parse_mac_address_lists --input-file fixtures/mac-oui/mac-address-list.txt --format pretty
security-workbench skills run parse_oui_registry_snapshots --input-file fixtures/mac-oui/oui-registry-snapshot.txt --format pretty
security-workbench skills run normalize_oui_registry_snapshot --input-file fixtures/mac-oui/oui-registry-snapshot.txt --format pretty
security-workbench skills run lookup_mac_vendor_local --input-file fixtures/mac-oui/mac-vendor-lookup-input.json --format pretty
```


## Output formats

Security Workbench supports both machine-readable and human-readable output.

```text
--format json    complete structured run output; source of truth for automation
--format pretty  bounded human-readable view for CLI review and manual QA
```

JSON output is the authoritative contract for automation, chaining, tests, and future API/web/MCP adapters. It preserves the complete run envelope, runtime metadata, skill output, warnings, and errors.

Pretty output is presentation only. It is rendered through the shared output-view path in this order:

```text
1. plugin-provided output.display model
2. existing skill-specific CLI renderer for retained legacy/simple skills
3. flat key/value fallback for simple primitive outputs
4. sanitized compact JSON fallback
```

Registered workflow final outputs should provide authored `output.display` models so humans do not have to read raw nested JSON. The current registered workflows are covered by first-party display models:

```text
browser_extension_review     -> generate_browser_extension_finding
static_analysis_triage       -> generate_static_analysis_triage_summary
certificate_review           -> review_certificate
jwt_review                   -> review_jwt
sbom_review                  -> review_sbom
package_manifest_review      -> review_package
lockfile_review              -> review_package
```

Display models are declarative presentation data. Plugins return rows, bullet sections, and bounded tables; the CLI validates and renders them safely. Display content is treated as untrusted. The renderer does not execute commands, read files, fetch URLs, expand templates, import callbacks, render raw HTML, or create clickable links. Rendered strings are bounded, sanitized, redacted, and defanged before they are written to the terminal.

For plugin author guidance, see `docs/plugins/README.md` and `docs/plugins/MAINTENANCE.md`.

## Current completed chains

The first registered artifact-to-finding workflow is browser extension permission review:

```text
parse_browser_extension_manifest
  → review_browser_extension_permissions
  → score_browser_extension_risk
  → generate_browser_extension_finding
```

The second registered workflow is static-analysis triage:

```text
parse_sarif
  → review_static_analysis_results
  → score_static_analysis_attention
  → generate_static_analysis_triage_summary
```

Additional registered parser-to-reviewer workflows cover unambiguous local review chains:

```text
parse_pem_certificate
  → review_certificate

parse_jwt
  → review_jwt

parse_sbom
  → review_sbom

parse_package_json
  → review_package

parse_lockfiles
  → review_package
```

Additional local chain examples are available as individual skill runs:

```text
lookup_ip_prefix_membership_local
  → review_prefix_membership

lookup_asn_membership_local
  → review_asn_membership
```

Detailed behavior lives in the core parser, reviewer, scoring, and output plugin docs.

## Validation

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```

Smoke can also be run by explicit section when validating an isolated area:

```bash
./security-workbench-full-smoke.sh --list-sections
./security-workbench-full-smoke.sh --section plugin:network-registries
```

## Security scanning

Security Workbench has a Semgrep baseline for local SAST validation. The baseline focuses on implementation findings and intentionally excludes fixture/test artifacts that contain synthetic attacker-shaped inputs.

See `docs/SECURITY_MODEL.md` for the Semgrep command, expected result, and exclusion rationale.

## Documentation

```text
docs/ENGINEERING.md          runtime, repo layout, implementation rules
docs/ROADMAP.md              current backlog and implementation order
docs/SECURITY_MODEL.md       trust boundaries, privacy, exposure, output safety
docs/FIXTURES.md             fixture policy and inventory
docs/recipes/README.md       copy/paste workflow recipes
docs/plugins/README.md       plugin and skill inventory
docs/plugins/*.md            per-plugin behavior and limits
```

## Security posture

Default posture:

```text
network disabled unless explicitly enabled
persistence disabled unless explicitly enabled
redaction enabled by default
external binaries denied by default
plugin-owned filesystem access denied by default
API/web/MCP exposure not implemented
```

Local means control-owned: artifacts stay inside the user's security boundary until external analysis is explicitly justified.
