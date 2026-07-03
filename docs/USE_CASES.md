# Use-case guide

This guide maps common security artifacts and analyst tasks to existing Security Workbench workflows, recipes, and plugin docs.

Use this when you know what kind of artifact or question you have, but do not know which skill or workflow to run first.

## Quick map

| I have / need | Start with | Detailed docs |
|---|---|---|
| Browser extension manifest or source review | `browser_extension_review` workflow | `docs/recipes/browser-extension-review.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| Semgrep, Checkov, Grype, SARIF, or TruffleHog output | static-analysis triage recipe/workflow | `docs/recipes/static-analysis-triage.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| `package.json`, lockfile, CycloneDX, or SPDX SBOM | package/SBOM review workflows | `docs/recipes/package-review.md`, `docs/recipes/sbom-review.md`, `docs/plugins/core-parsers.md` |
| PEM certificate | `certificate_review` workflow | `docs/recipes/certificate-review.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| JWT | `jwt_review` workflow | `docs/recipes/jwt-review.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| URL, defanged URL, or suspicious link text | URL review recipe | `docs/recipes/url-review.md`, `docs/plugins/core-utilities.md`, `docs/plugins/core-reviewers.md` |
| Email headers | email header review recipe | `docs/recipes/email-header-review.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| HTTP response headers | security headers review recipe | `docs/recipes/security-headers-review.md`, `docs/plugins/core-parsers.md`, `docs/plugins/core-reviewers.md` |
| ASN, IP prefix, BGP, RIR, or prefix2as local data | network registry plugin | `docs/plugins/plugin-network-registries.md` |
| MAC addresses or OUI registry snapshot | MAC/OUI plugin | `docs/plugins/plugin-mac-oui.md` |
| Markdown, JSON, or finding output | output plugin | `docs/plugins/core-output.md` |

## Common paths

### Review a browser extension

Use this when you have a browser extension manifest or extension source and want a local evidence-backed permission review.

Start with:

```bash
security-workbench workflows run browser_extension_review \
  --input-file fixtures/browser-extension/manifest-v3-basic.json \
  --format pretty
```

This observes:

```text
manifest version
permissions
host permissions
content scripts
background/service worker surfaces
review signals
risk scoring
finding/export-ready output
```

It does not claim:

```text
store reputation
runtime behavior not visible in the manifest
maliciousness
external vendor trust
```

### Triage static-analysis scanner output

Use this when you have scanner output and need a deduplicated, evidence-backed triage summary.

Start with:

```bash
security-workbench workflows run static_analysis_triage \
  --input-file fixtures/scanners/semgrep-results.json \
  --format pretty
```

This observes:

```text
scanner results
severity/status fields
paths/resources
rule metadata
normalization and duplicate groups
review-priority signals
```

It does not claim:

```text
that every scanner result is exploitable
that scanner severity equals business risk
that source code has been fully audited
```

### Review package, lockfile, or SBOM artifacts

Use this when you have package metadata, lockfiles, or SBOM inventory and want local supply-chain review.

Start with one of:

```bash
security-workbench workflows run package_manifest_review \
  --input-file fixtures/packages/package.json \
  --format pretty

security-workbench workflows run lockfile_review \
  --input-file fixtures/lockfiles/package-lock.json \
  --format pretty

security-workbench workflows run sbom_review \
  --input-file fixtures/sbom/cyclonedx.json \
  --format pretty
```

This observes:

```text
package metadata
scripts
dependencies
lockfile package graph
SBOM component inventory
license and external-reference metadata when present
```

It does not claim:

```text
live CVE status
OSV/GHSA status
package maintainer reputation
current registry metadata
```

### Review a JWT

Use this when you have a JWT string and want local header/claim/security-shape review.

Start with:

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/example.jwt \
  --format pretty
```

This observes:

```text
header fields
algorithm choice
claim names and timestamps
signature presence
local review signals
```

It does not claim:

```text
signature validity
issuer trust
token revocation status
identity authorization correctness
```

### Review a PEM certificate

Use this when you have a PEM certificate and want local certificate metadata review.

Start with:

```bash
security-workbench workflows run certificate_review \
  --input-file fixtures/certificates/example-cert.pem \
  --format pretty
```

This observes:

```text
subject
issuer
validity dates
SANs
fingerprints
public key metadata
review signals
```

It does not claim:

```text
live chain validity
revocation status
certificate transparency history
current domain deployment
```

### Review URL or defanged URL text

Use this when you have suspicious URLs, defanged URLs, or text that may contain URL indicators.

Start with:

```bash
security-workbench skills run extract_defanged_urls \
  --input-file fixtures/urls/defanged-urls.txt \
  --format pretty
```

Then review URL structure with the URL review recipe.

This observes:

```text
URL structure
scheme
hostname/path/query shape
defanged indicators
local phishing-shape signals
```

It does not claim:

```text
live reputation
phishing verdict
URLhaus status
DNS resolution
remote content behavior
```

### Review email headers

Use this when you have raw email headers and want local routing/authentication/header-shape review.

Start with:

```bash
security-workbench skills run parse_email_headers \
  --input-file fixtures/email-headers/basic-phish.txt \
  --format pretty
```

Then follow `docs/recipes/email-header-review.md`.

This observes:

```text
header fields
received-chain shape
authentication-result fields when present
identity mismatch indicators
routing delays or anomalies visible in headers
```

It does not claim:

```text
SPF/DKIM/DMARC live validation
sender reputation
mailbox compromise
campaign attribution
```

### Review HTTP security headers

Use this when you have HTTP response headers and want local security-header review.

Start with:

```bash
security-workbench skills run parse_http_headers \
  --input-file fixtures/http-headers/security-headers.txt \
  --format pretty
```

Then follow `docs/recipes/security-headers-review.md`.

This observes:

```text
security header presence
header values
cookie flags when present
missing or weak header patterns
```

It does not claim:

```text
live site deployment state
browser exploitability
server configuration ownership
```

### Build local network registry context

Use this when you have local ASN, IP prefix, BGP, RIR delegated stats, or RouteViews/CAIDA prefix2as artifacts.

Start with:

```bash
security-workbench skills run parse_rir_delegated_stats \
  --input-file fixtures/asn/rir-delegated-stats.txt \
  --format pretty

security-workbench skills run parse_routeviews_prefix2as_snapshot \
  --input-file fixtures/asn/routeviews-prefix2as-snapshot.txt \
  --format pretty
```

Then use the lookup and review skills in `docs/plugins/plugin-network-registries.md`.

This observes:

```text
local registry rows
local ASN/IP prefix membership
local policy observations
local prefix/origin observations
local review signals
```

It does not claim:

```text
live BGP state
live RDAP/WHOIS ownership
maliciousness
reputation
current reachability
```

### Build local MAC/OUI context

Use this when you have MAC address observations and an OUI registry snapshot.

Start with:

```bash
security-workbench skills run parse_mac_address_list \
  --input-file fixtures/mac-oui/mac-addresses.txt \
  --format pretty

security-workbench skills run parse_oui_registry_snapshot \
  --input-file fixtures/mac-oui/oui-registry-snapshot.txt \
  --format pretty
```

Then use `normalize_oui_registry_snapshot` and `lookup_mac_vendor_local` in `docs/plugins/plugin-mac-oui.md`.

This observes:

```text
MAC address shape
OUI assignments from local data
local vendor-name matches
unmatched addresses
```

It does not claim:

```text
live vendor lookup
asset ownership
endpoint identity
device fingerprinting certainty
network scan results
```

## Choosing between recipes, workflows, and skills

```text
Use registered workflows when one exists for your artifact.
Use recipes when a workflow does not exist yet or when you want to understand the chain.
Use individual skills when testing a parser, troubleshooting, or composing a new workflow.
```

## Future discovery direction

The CLI may later add deterministic suggestion features that route artifacts to likely workflows or plugin docs. Until then, this guide is the root navigation layer.
