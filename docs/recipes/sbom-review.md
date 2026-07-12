# SBOM review

Use this when you have CycloneDX or SPDX SBOM JSON and want local inventory-quality review. The `plugin-sbom` package owns both skills and the registered workflow.

## Command

```bash
security-workbench workflows run sbom_review \
  --input-file fixtures/sbom/cyclonedx.json \
  --format pretty
```

## Review the output

Look at:

```text
SBOM Review
SBOM format
Component count
Package/service counts
Identifier counts
External reference counts
Signals
Evidence
Limitations
```

## Export JSON

```bash
security-workbench workflows run sbom_review \
  --input-file fixtures/sbom/cyclonedx.json \
  --format json
```

## Limits

This does not query vulnerability feeds, validate provenance, verify signatures, check package reputation, determine reachability, score risk, or generate findings.

## Debug chain

```bash
security-workbench skills run parse_sbom \
  --input-file fixtures/sbom/cyclonedx.json \
  > /tmp/sw-sbom.parsed.json

security-workbench skills run review_sbom \
  --input-file /tmp/sw-sbom.parsed.json \
  --format pretty
```
