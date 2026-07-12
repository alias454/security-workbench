# Plugin: plugin-browser-extension

Local browser extension manifest parsing, permission review, deterministic scoring, finding generation, and workflow support.

## Status

```text
Package: plugins/plugin-browser-extension
NPM name: @security-workbench/plugin-browser-extension
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 4
Implemented workflows: 1
```

## Boundary

```text
parse supplied WebExtensions-style manifest JSON
review declared permissions and browser-facing surfaces
score review attention deterministically
produce an evidence-linked draft finding and Markdown summary
never install or execute an extension
never retrieve browser-store or publisher metadata
never perform network enrichment
never claim malicious or benign behavior
```

## Implemented skills

| Skill | Input | Output |
|---|---|---|
| `parse_browser_extension_manifest` | Manifest V2/V3-style JSON | observed manifest generation, permissions, host access, content scripts, background, exposed resources, and compatibility metadata |
| `review_browser_extension_permissions` | parser output or JSON run result | evidence-backed permission and exposure signals |
| `score_browser_extension_risk` | reviewer output or JSON run result | deterministic review-attention score, category contributions, evidence refs, and limitations |
| `generate_browser_extension_finding` | scorer output or JSON run result | draft `FindingRecord`, Markdown summary, and first-party display model |

## Registered workflow

```text
browser_extension_review
  parse_browser_extension_manifest
  → review_browser_extension_permissions
  → score_browser_extension_risk
  → generate_browser_extension_finding
```

The workflow preserves existing skill names, step IDs, output contracts, evidence references, and CLI behavior. The plugin owns the workflow definition and declares it in `plugin.security-workbench.json`; the CLI still statically imports official plugin code and registers the workflow only when all required skills are available.

## Review surfaces

The parser and reviewer cover:

```text
Manifest V2 and V3 indicators
required and optional API permissions
required and optional host permissions
broad or wildcard host access
content script matches
background pages, scripts, and service workers
externally_connectable declarations
web_accessible_resources
update_url presence
oauth2 presence
content_security_policy presence
browser-specific and legacy keys
unknown or unmodeled top-level keys
```

The score is a bounded review-attention aid, not a maliciousness verdict. Source code, runtime behavior, publisher identity, update provenance, and store reputation remain outside the workflow.

## Examples

Run the full workflow:

```bash
security-workbench workflows run browser_extension_review \
  --input-file "$PWD/fixtures/browser-extension/manifest-v2-broad-hosts.json" \
  --format pretty
```

Inspect intermediate stages:

```bash
security-workbench skills run parse_browser_extension_manifest \
  --input-file "$PWD/fixtures/browser-extension/manifest-v3-basic.json" \
  > /tmp/browser-extension.parsed.json

security-workbench skills run review_browser_extension_permissions \
  --input-file /tmp/browser-extension.parsed.json \
  > /tmp/browser-extension.review.json

security-workbench skills run score_browser_extension_risk \
  --input-file /tmp/browser-extension.review.json \
  > /tmp/browser-extension.score.json

security-workbench skills run generate_browser_extension_finding \
  --input-file /tmp/browser-extension.score.json \
  --format pretty
```

## Fixtures

Top-level manual and smoke fixtures remain under:

```text
fixtures/browser-extension/
```

They cover Manifest V2, Manifest V3, broad hosts, declarative net request, Firefox/Gecko variants, Safari-compatible metadata, legacy application keys, and unknown top-level keys.

## Validation

```bash
pnpm --filter @security-workbench/plugin-browser-extension build
pnpm --filter @security-workbench/plugin-browser-extension test
pnpm --filter @security-workbench/plugin-browser-extension typecheck:test
```

Run the full repository gate before merge:

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```
