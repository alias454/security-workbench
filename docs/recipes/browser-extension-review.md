# Browser extension review

Use this when you have a browser extension manifest and want a local permission and browser-surface review.

Implementation details and boundaries are documented in `docs/plugins/plugin-browser-extension.md`.

## Command

```bash
security-workbench workflows run browser_extension_review \
  --input-file fixtures/browser-extension/manifest-v2-broad-hosts.json \
  --format pretty
```

## Review the output

Look at:

```text
Browser Extension Finding
Score
Risk level
Review attention level
Signals
Evidence
Recommended review actions
Limitations
```

## Export JSON

```bash
security-workbench workflows run browser_extension_review \
  --input-file fixtures/browser-extension/manifest-v2-broad-hosts.json \
  --format json
```

## Limits

This does not install the extension, execute code, inspect files outside the provided manifest, contact browser stores, resolve update URLs, perform reputation checks, or decide whether the extension is malicious.

## Debug chain

```bash
security-workbench skills run parse_browser_extension_manifest \
  --input-file fixtures/browser-extension/manifest-v2-broad-hosts.json \
  > /tmp/sw-extension.parsed.json

security-workbench skills run review_browser_extension_permissions \
  --input-file /tmp/sw-extension.parsed.json \
  > /tmp/sw-extension.review.json

security-workbench skills run score_browser_extension_risk \
  --input-file /tmp/sw-extension.review.json \
  > /tmp/sw-extension.score.json

security-workbench skills run generate_browser_extension_finding \
  --input-file /tmp/sw-extension.score.json \
  --format pretty
```
