# Plugin: plugin-url-triage

Local URL extraction, credential-safe parsing, and evidence-backed structural review.

## Status

```text
Package: plugins/plugin-url-triage
NPM name: @security-workbench/plugin-url-triage
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 3
Implemented workflows: 0
```

## Boundary

```text
extract and normalize supplied defanged HTTP/HTTPS URL candidates
parse supplied URLs without exposing embedded credentials
review observed URL structure into evidence-backed signals
never fetch a URL or follow redirects
never perform DNS, reputation, typosquat, or content enrichment
never classify a URL as phishing, malicious, benign, or safe
```

Shared URL encoding/decoding, IOC defang/refang, indicator normalization, and generic URL extraction remain in `core-utilities`.

## Implemented skills

| Skill | Input | Output |
|---|---|---|
| `extract_defanged_urls` | raw suspicious URL text or `normalize_indicators` output | normalized URL observations, source metadata, transformation counts, limitations, and warnings |
| `parse_url` | one absolute URL string | credential-redacted URL components and grouped query parameters |
| `review_url` | `extract_defanged_urls` output or JSON run result | evidence-backed URL structure observations and signals without scoring or verdicts |

## Manual review chain

This migration preserves the existing recipe-level chain and does not add a registered workflow:

```text
normalize_indicators          shared core primitive
  → extract_defanged_urls     plugin-url-triage
  → review_url                plugin-url-triage
```

Run it from the repository root:

```bash
security-workbench skills run normalize_indicators \
  --input-file "$PWD/fixtures/iocs/defanged-indicators.txt" \
  > /tmp/sw-url.indicators.json

security-workbench skills run extract_defanged_urls \
  --input-file /tmp/sw-url.indicators.json \
  > /tmp/sw-url.extracted.json

security-workbench skills run review_url \
  --input-file /tmp/sw-url.extracted.json \
  --format pretty
```

A direct parser check remains available:

```bash
security-workbench skills run parse_url \
  --input "https://user:pass@example.com/path?next=/login" \
  --format pretty
```

## Review surfaces

The reviewer reports observed structure including:

```text
plain HTTP
userinfo presence
IP-literal hosts
non-default ports
punycode hosts
long URLs and hostnames
many subdomains
query and fragment presence
redirect-like parameter names
suspicious file extensions
```

These are review signals, not maliciousness claims.

## Fixtures

Top-level fixtures remain under:

```text
fixtures/iocs/
```

They are shared with generic IOC normalization and extraction because the same supplied text exercises both shared primitives and URL-domain behavior.

## Validation

```bash
pnpm --filter @security-workbench/plugin-url-triage... build
pnpm --filter @security-workbench/plugin-url-triage test
pnpm --filter @security-workbench/plugin-url-triage typecheck:test
```

Run the full repository gate before merge:

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```
