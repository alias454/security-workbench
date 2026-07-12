import type { WorkflowDefinition } from "@security-workbench/schemas";

export const sbomReviewWorkflow: WorkflowDefinition = {
  name: "sbom_review",
  version: "0.1.0",
  description: "Parse a CycloneDX or SPDX SBOM and review observed inventory quality.",
  discovery: {
    summary: "Review SBOM inventory quality.",
    about: "Parses CycloneDX or SPDX SBOM JSON and reviews local inventory-quality signals.",
    use_cases: ["You have an SBOM and want local inventory-quality review signals."],
    inputs: ["CycloneDX or SPDX SBOM JSON."],
    output: "SBOM review display model and complete JSON run output.",
    limits: [
      "Does not perform vulnerability lookup.",
      "Does not verify package provenance.",
      "Does not determine exploitability.",
    ],
  },
  steps: [
    { id: "parse", skill: "parse_sbom" },
    { id: "review", skill: "review_sbom", input_from: "parse" },
  ],
};
