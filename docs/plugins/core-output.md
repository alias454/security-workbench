# Plugin: core-output

Deterministic local output skills that turn scored or reviewed evidence into draft findings and export-ready text.

## Status

```text
Package: plugins/core-output
NPM name: @security-workbench/core-output
Quality: core
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 5
```

## Boundary

```text
Parsers observe.
Reviewers interpret with evidence.
Scorers prioritize reviewed signals.
Output skills generate findings and export text.
```

Output skills must remain evidence-linked. They may format or publish structured conclusions, but they must not invent evidence, perform enrichment, or silently change the underlying risk assessment.

## Implemented skills

| Skill | Input | Output |
|---|---|---|
| `generate_browser_extension_finding` | `score_browser_extension_risk` output or JSON run result | draft finding record plus Markdown summary |
| `generate_static_analysis_triage_summary` | `score_static_analysis_attention` output or JSON run result | draft static-analysis triage finding plus Markdown summary |
| `generate_finding` | existing `FindingRecord`, finding-bearing output, or analysis output | generic draft finding record |
| `export_markdown` | Markdown-bearing output, finding-bearing output, or JSON-compatible value | Markdown export object |
| `export_json` | JSON-compatible value or JSON run result | deterministic pretty-printed JSON export object |

## `generate_browser_extension_finding`

Generates a draft browser extension permission finding from deterministic browser extension scoring output.

It reports:

```text
artifact identity
source score artifact reference
source review artifact reference
source manifest artifact reference
finding template name
score and max score
review attention level
risk level
confidence
evidence reference count
signal reference count
structured FindingRecord
Markdown summary
limitations
warnings
```

It intentionally does not:

```text
inspect extension source code
install or execute extensions
contact browser stores
perform publisher or host reputation lookup
perform network enrichment
change score weighting
claim malicious or benign behavior
send findings to external systems
persist findings
```

## Example chain

```bash
security-workbench skills run parse_browser_extension_manifest \
  --input-file "$PWD/fixtures/browser-extension/manifest-v2-broad-hosts.json" > /tmp/manifest.parsed.json

security-workbench skills run review_browser_extension_permissions \
  --input-file /tmp/manifest.parsed.json > /tmp/manifest.review.json

security-workbench skills run score_browser_extension_risk \
  --input-file /tmp/manifest.review.json > /tmp/manifest.score.json

security-workbench skills run generate_browser_extension_finding \
  --input-file /tmp/manifest.score.json \
  --format pretty
```

## Tests

```bash
pnpm --filter @security-workbench/core-output test
pnpm --filter @security-workbench/core-output typecheck:test
pnpm --filter @security-workbench/core-output build
```


## `generate_static_analysis_triage_summary`

Generates a draft static-analysis triage summary from deterministic static-analysis attention scoring output.

It reports:

```text
artifact identity
source score artifact reference
source review artifact reference
source SARIF artifact reference
summary template name
score and max score
review attention level
risk level
confidence
evidence reference count
signal reference count
structured FindingRecord
Markdown summary
limitations
warnings
```

It intentionally does not:

```text
inspect source code
run scanners
contact scanner services
perform CVE, EPSS, KEV, package, or repository enrichment
verify true-positive or false-positive status
send findings to external systems
persist findings
```

## Static-analysis example

```bash
security-workbench workflows run static_analysis_triage \
  --input-file "$PWD/fixtures/sarif/codeql-results.sarif" \
  --format pretty
```


## Generic output helpers

`generate_finding`, `export_markdown`, and `export_json` provide small generic output helpers for workflow outputs.

Output safety notes:

```text
Markdown export escapes raw HTML characters before Markdown control characters
JSON export normalizes circular and duplicate object references before serialization
export helpers enforce depth, node, array-item, and object-key budgets before JSON.stringify
export_json is deterministic for normal JSON-compatible data but is not a lossless serializer for arbitrary object graphs
```

They intentionally do not:

```text
publish findings
write tickets
persist exports
perform enrichment
verify true-positive or false-positive status
assign ownership
```

Example:

```bash
pnpm cli:install-local

security-workbench workflows run static_analysis_triage --input-file fixtures/sarif/codeql-results.sarif > /tmp/static-analysis.workflow.json

security-workbench skills run export_markdown --input-file /tmp/static-analysis.workflow.json --format pretty

security-workbench skills run export_json --input-file /tmp/static-analysis.workflow.json --format pretty
```
