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

export const workflows = [
  jwtReviewWorkflow,
] as const;
