import type { WorkflowDefinition } from "@security-workbench/schemas";

export const staticAnalysisTriageWorkflow: WorkflowDefinition = {
  name: "static_analysis_triage",
  version: "0.1.0",
  description: "Parse SARIF, review scanner results, score review attention, and generate a triage summary.",
  discovery: {
    summary: "Triage SARIF static-analysis results.",
    about: "Runs the local SARIF triage chain and produces deterministic review-attention output.",
    use_cases: [
      "You have SARIF output and want a compact local triage summary.",
      "You want parser, reviewer, score, and finding output from one command.",
    ],
    inputs: ["SARIF JSON."],
    output: "Static-analysis triage summary, display model, and complete JSON run output.",
    limits: [
      "Does not inspect source code beyond SARIF-provided locations.",
      "Does not prove exploitability.",
      "Does not replace human review.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_sarif",
    },
    {
      id: "review",
      skill: "review_static_analysis_results",
      input_from: "parse",
    },
    {
      id: "score",
      skill: "score_static_analysis_attention",
      input_from: "review",
    },
    {
      id: "summary",
      skill: "generate_static_analysis_triage_summary",
      input_from: "score",
    },
  ],
};
