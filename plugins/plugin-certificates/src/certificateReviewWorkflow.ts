import type { WorkflowDefinition } from "@security-workbench/schemas";

export const certificateReviewWorkflow: WorkflowDefinition = {
  name: "certificate_review",
  version: "0.1.0",
  description: "Parse a PEM certificate artifact and review observed certificate metadata.",
  discovery: {
    summary: "Review PEM certificate metadata.",
    about: "Parses PEM certificate blocks and reviews local certificate metadata signals.",
    use_cases: ["You have PEM certificate text and want local metadata review signals."],
    inputs: ["PEM CERTIFICATE text."],
    output: "Certificate review display model and complete JSON run output.",
    limits: [
      "Does not validate trust chains.",
      "Does not check revocation.",
      "Does not perform network lookups.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_pem_certificate",
    },
    {
      id: "review",
      skill: "review_certificate",
      input_from: "parse",
    },
  ],
};
