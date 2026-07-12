import { describe, expect, it } from "vitest";

import { skills, staticAnalysisTriageWorkflow, workflows } from "../src/index.js";

describe("plugin-scanner-normalize", () => {
  it("owns scanner parsing, normalization, triage, and output skills", () => {
    expect(skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_trufflehog_ndjson",
      "parse_sarif",
      "parse_semgrep_json",
      "parse_checkov_json",
      "parse_grype_json",
      "normalize_scanner_results",
      "dedupe_scanner_results",
      "scanner_summary",
      "merge_scanner_results",
      "review_static_analysis_results",
      "score_static_analysis_attention",
      "generate_static_analysis_triage_summary",
    ]);
  });

  it("owns the static analysis triage workflow", () => {
    expect(workflows).toEqual([staticAnalysisTriageWorkflow]);
    expect(staticAnalysisTriageWorkflow.name).toBe("static_analysis_triage");
    expect(staticAnalysisTriageWorkflow.steps).toEqual([
      { id: "parse", skill: "parse_sarif" },
      { id: "review", skill: "review_static_analysis_results", input_from: "parse" },
      { id: "score", skill: "score_static_analysis_attention", input_from: "review" },
      { id: "summary", skill: "generate_static_analysis_triage_summary", input_from: "score" },
    ]);
  });
});
