# Plugin: core-scoring

Deterministic local scoring skills that prioritize reviewed signals without generating findings.

## Status

```text
Package: plugins/core-scoring
NPM name: @security-workbench/core-scoring
Quality: beta
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 1
```

## Boundary

```text
Parsers observe.
Reviewers interpret with evidence.
Scorers prioritize reviewed signals.
Finding/export plugins publish output later.
```

Scoring skills must be deterministic, explainable, evidence-linked, and clear about limitations. A score is not a maliciousness verdict.

## Implemented skills

| Skill | Input | Output |
|---|---|---|
| `score_static_analysis_attention` | `review_static_analysis_results` output or JSON run result | deterministic static-analysis review-attention score and risk assessment |

## `score_static_analysis_attention`

Scores static-analysis review signals into a bounded review-attention assessment.

It reports:

```text
artifact identity
source review artifact reference
score model name
raw and capped score
review attention level
risk level
confidence
review signal count
contributing signal count
category scores
contributing signal types
unmatched signal types
risk assessment
per-signal score contributions
limitations
warnings
```

It intentionally does not:

```text
inspect source code
run scanners
contact scanner services
perform enrichment
verify exploitability
generate findings
claim true-positive or false-positive status
```
