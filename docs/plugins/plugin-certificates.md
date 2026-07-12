# Plugin: plugin-certificates

Local PEM certificate parsing, evidence-backed metadata review, and registered certificate review workflow.

Status:

```text
Package: plugins/plugin-certificates
NPM name: @security-workbench/plugin-certificates
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 2
Owned workflows: 1
```

## Purpose

`plugin-certificates` owns the certificate domain boundary:

```text
PEM CERTIFICATE text
  → parse_pem_certificate
  → review_certificate
```

The parser extracts bounded X.509 metadata through Node.js `X509Certificate`. The reviewer interprets only those parsed observations into evidence-backed local signals.

## Implemented skills

| Skill | Category | Purpose |
|---|---|---|
| `parse_pem_certificate` | parser | Parse PEM CERTIFICATE blocks into subjects, issuers, encoded validity dates, fingerprints, SANs, CA state, and public-key metadata. |
| `review_certificate` | reviewer | Review parsed certificate observations and emit evidence-backed metadata signals without trust-chain validation. |

## Owned workflow

```text
certificate_review
```

Workflow steps:

```text
parse_pem_certificate
→ review_certificate
```

## Boundary

This plugin remains local-only:

```text
no network
no trust-chain or trust-anchor validation
no hostname matching
no revocation checks
no certificate-transparency lookup
no live deployment inspection
no current-time expiration verdict
no scoring
no findings
no trusted, untrusted, valid, invalid, malicious, or benign verdicts
```

Parseability and encoded date fields are observations only. They do not establish certificate trustworthiness or deployment validity.

## Input and output behavior

### `parse_pem_certificate`

Input:

```text
one bounded UTF-8 string containing one or more PEM CERTIFICATE blocks
```

Output includes:

```text
line-ending and physical-line observations
PEM block count
valid and invalid block counts
subjects and issuers
serial numbers
encoded validity dates and ISO conversions when parseable
SHA-256 and SHA-1 fingerprints
subject alternative names
CA state
public-key type and observed size
warnings for invalid blocks
```

The parser rejects input with no certificate block and input where every observed block is invalid.

### `review_certificate`

Accepted input:

```text
parse_pem_certificate output object
JSON string containing parse_pem_certificate output
JSON string containing a full skill run result whose output is parse_pem_certificate output
```

Output includes:

```text
source parser and warning count
reviewed certificate count
CA and self-issued observations
missing subjectAltName observations for non-CA certificates
small public-key observations
long encoded validity-window observations
invalid block observations
evidence records
signal records
explicit limitations
display model
```

## Shared primitives

The plugin directly depends on `core-parsers` for stable, domain-neutral text/parser helpers:

```text
normalizeTextInput
detectLineEnding
physicalLineCount
uniqueSorted
NativeJsonLineEnding
```

It does not duplicate those helpers and does not depend on sibling domain plugins.

## Workflow example

```bash
security-workbench workflows run certificate_review \
  --input-file "$PWD/fixtures/certificates/example-cert.pem" \
  --format pretty
```

Manual skill chain:

```bash
security-workbench skills run parse_pem_certificate \
  --input-file "$PWD/fixtures/certificates/example-cert.pem" \
  > /tmp/certificate.parsed.json

security-workbench skills run review_certificate \
  --input-file /tmp/certificate.parsed.json \
  --format pretty
```

## Plugin controls

The default profile enables the plugin. The minimal profile excludes it unless explicitly or persistently enabled.

```bash
security-workbench plugins describe plugin-certificates
security-workbench plugins disable plugin-certificates
security-workbench plugins reset plugin-certificates
```

Disabling the plugin removes both skills and the dependent `certificate_review` workflow from runtime registration.

## Validation

```bash
pnpm --filter @security-workbench/plugin-certificates... build
pnpm --filter @security-workbench/plugin-certificates test
pnpm --filter @security-workbench/plugin-certificates typecheck:test
```

Repository-wide validation remains:

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```
