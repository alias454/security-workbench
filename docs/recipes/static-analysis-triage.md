# Static-analysis triage

Use this when you have SARIF scanner output and want a local triage summary. The workflow is owned by `plugin-scanner-normalize`.

## Command

```bash
security-workbench workflows run static_analysis_triage \
  --input-file fixtures/sarif/codeql-results.sarif \
  --format pretty
```

## Review the output

Look at:

```text
Static-analysis triage summary
Score
Risk level
Review attention level
Observed behavior
Inferred risk
Recommended triage actions
Open questions
Limitations
```

## Export JSON

```bash
security-workbench workflows run static_analysis_triage \
  --input-file fixtures/sarif/codeql-results.sarif \
  --format json
```

## Limits

This does not run scanners, inspect source code outside the scanner output, verify true-positive status, check reachability, perform enrichment, or prove exploitability.

## Debug chain

```bash
security-workbench skills run parse_sarif \
  --input-file fixtures/sarif/codeql-results.sarif \
  > /tmp/sw-static.parsed.json

security-workbench skills run review_static_analysis_results \
  --input-file /tmp/sw-static.parsed.json \
  > /tmp/sw-static.review.json

security-workbench skills run score_static_analysis_attention \
  --input-file /tmp/sw-static.review.json \
  > /tmp/sw-static.score.json

security-workbench skills run generate_static_analysis_triage_summary \
  --input-file /tmp/sw-static.score.json \
  --format pretty
```
