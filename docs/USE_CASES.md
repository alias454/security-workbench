# Use-case guide

Use this page when you know the artifact you have, but not which command to run first.

Security Workbench is local and deterministic. It parses artifacts, extracts structure, emits review signals, and can produce draft finding output for supported workflows. It does not perform external enrichment unless a future skill explicitly says so.

## Start here

| Artifact or task | Run first | Recipe |
|---|---|---|
| Browser extension manifest | `browser_extension_review` | `docs/recipes/browser-extension-review.md` |
| SARIF static-analysis output | `static_analysis_triage` | `docs/recipes/static-analysis-triage.md` |
| PEM certificate | `certificate_review` | `docs/recipes/certificate-review.md` |
| JWT | `jwt_review` | `docs/recipes/jwt-review.md` |
| CycloneDX or SPDX SBOM | `sbom_review` | `docs/recipes/sbom-review.md` |
| `package.json` | `package_manifest_review` | `docs/recipes/package-review.md` |
| npm/pnpm/yarn lockfile | `lockfile_review` | `docs/recipes/package-review.md` |
| Defanged or suspicious URLs | manual URL chain | `docs/recipes/url-review.md` |
| Email headers | manual email-header chain | `docs/recipes/email-header-review.md` |
| HTTP response headers | manual security-header chain | `docs/recipes/security-headers-review.md` |

## Output choice

Use pretty output for human review:

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/alg-none.jwt \
  --format pretty
```

Use JSON output for chaining, automation, tests, or future adapters:

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/alg-none.jwt \
  --format json
```

Pretty output is presentation only. JSON output is the source of truth.

## Common review pattern

For each recipe, check:

```text
1. artifact identity
2. observed fields and counts
3. signals
4. evidence
5. warnings
6. limitations
```

Treat signals as review leads. They are not proof of exploitability, maliciousness, compliance, or production impact.

## Local-only limits

Current recipes do not:

```text
fetch URLs
query DNS, RDAP, OSV, GHSA, NVD, EPSS, KEV, CT, or package registries
install packages
run browser extensions
verify JWT signatures
validate certificate chains
inspect source files outside the provided artifact
persist results
send data externally
```

Use the output to decide what a human or later enrichment step should check next.
