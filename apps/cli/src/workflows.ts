import type { WorkflowDefinition } from "@security-workbench/schemas";

export const jwtReviewWorkflow: WorkflowDefinition = {
  name: "jwt_review",
  version: "0.1.0",
  description: "Parse a JWT and review observed header, claim, and signature metadata.",
  discovery: {
    summary: "Review JWT header and claim signals.",
    about: "Parses a JWT and reviews deterministic local signals from the header and payload.",
    use_cases: ["You have a JWT and want local header and claim review signals."],
    inputs: ["JWT text."],
    output: "JWT review display model and complete JSON run output.",
    limits: [
      "Does not verify signatures.",
      "Does not validate issuer or audience.",
      "Does not retrieve JWKS.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_jwt",
    },
    {
      id: "review",
      skill: "review_jwt",
      input_from: "parse",
    },
  ],
};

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
    {
      id: "parse",
      skill: "parse_sbom",
    },
    {
      id: "review",
      skill: "review_sbom",
      input_from: "parse",
    },
  ],
};

export const workflows = [
  jwtReviewWorkflow,
  sbomReviewWorkflow,
] as const;
