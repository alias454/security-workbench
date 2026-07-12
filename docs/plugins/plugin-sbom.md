# Plugin: plugin-sbom

Local CycloneDX and SPDX parsing, evidence-backed inventory-quality review, and workflow ownership.

Status:

```text
Package: plugins/plugin-sbom
NPM name: @security-workbench/plugin-sbom
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 2
Owned workflows: 1
```

## Purpose

`plugin-sbom` owns the SBOM domain boundary. It parses bounded CycloneDX or SPDX JSON into structured inventory observations and emits evidence-backed inventory-quality signals without vulnerability lookup, package reputation checks, provenance validation, scoring, or findings.

## Implemented skills

| Skill | Input | Output summary |
|---|---|---|
| `parse_sbom` | CycloneDX or SPDX SBOM JSON | components/packages, versions, suppliers, licenses, identifiers, external references, and dependency metadata |
| `review_sbom` | parser output or its JSON run result | evidence-backed inventory-quality signals and explicit limitations |

## Owned workflow

```text
sbom_review
  parse_sbom
  → review_sbom
```

## Dependencies

```text
@security-workbench/core-parsers
@security-workbench/schemas
```

The direct `core-parsers` dependency provides generic bounded text and native-JSON helpers. SBOM interpretation remains inside this plugin.

## Security boundary

```text
no vulnerability lookup
no package reputation or maintainer-trust lookup
no provenance, signature, or attestation validation
no dependency reachability or exploitability claims
no network enrichment
no risk scoring
no finding generation
```

SBOM fields may contain attacker-controlled package names, versions, supplier names, paths, identifiers, and external-reference URLs. Treat all artifact-derived values as untrusted presentation data.

## Examples

```bash
security-workbench workflows run sbom_review \
  --input-file "$PWD/fixtures/sbom/cyclonedx.json" \
  --format pretty
```

Manual chain:

```bash
security-workbench skills run parse_sbom \
  --input-file "$PWD/fixtures/sbom/cyclonedx.json" \
  > /tmp/sbom.parsed.json
security-workbench skills run review_sbom \
  --input-file /tmp/sbom.parsed.json \
  --format pretty
```

## Limitations

- Review is based only on observed SBOM metadata.
- Missing metadata is an inventory-quality signal, not proof of a vulnerable or malicious component.
- Package identifiers are not resolved against registries or vulnerability sources.
- SBOM provenance, signer identity, and build attestation trust are not validated.
- Dependency reachability and exploitability are not determined.
