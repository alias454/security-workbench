# Plugin: core-output

Deterministic local output skills that turn scored or reviewed evidence into draft findings and export-ready text.

## Status

```text
Package: plugins/core-output
NPM name: @security-workbench/core-output
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 3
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
| `generate_finding` | existing `FindingRecord`, finding-bearing output, or analysis output | generic draft finding record |
| `export_markdown` | Markdown-bearing output, finding-bearing output, or JSON-compatible value | Markdown export object |
| `export_json` | JSON-compatible value or JSON run result | deterministic pretty-printed JSON export object |

## Generic output helpers

`generate_finding`, `export_markdown`, and `export_json` provide small generic output helpers for workflow outputs.

`core-output` also exports the deterministic `markdownEscape` helper for first-party domain finding generators that need the same output-safety behavior without duplicating it.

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

security-workbench skills run export_markdown --input-file /tmp/static-analysis.workflow.json --format pretty

security-workbench skills run export_json --input-file /tmp/static-analysis.workflow.json --format pretty
```
