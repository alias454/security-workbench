import type { WorkflowDefinition } from "@security-workbench/schemas";

export const browserExtensionReviewWorkflow: WorkflowDefinition = {
  name: "browser_extension_review",
  version: "0.1.0",
  description: "Parse, review, score, and generate a draft finding for a browser extension manifest.",
  discovery: {
    summary: "Review browser extension permissions.",
    about: "Runs the local browser extension manifest review chain and produces a draft permission finding.",
    use_cases: [
      "You have a browser extension manifest and want a local permission review.",
      "You want parser, reviewer, score, and finding output from one command.",
    ],
    inputs: ["Browser extension manifest JSON."],
    output: "Draft browser extension finding, Markdown summary, display model, and complete JSON run output.",
    limits: [
      "Does not install or execute the extension.",
      "Does not retrieve extension store metadata.",
      "Does not determine whether the extension is malicious.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_browser_extension_manifest",
    },
    {
      id: "review",
      skill: "review_browser_extension_permissions",
      input_from: "parse",
    },
    {
      id: "score",
      skill: "score_browser_extension_risk",
      input_from: "review",
    },
    {
      id: "finding",
      skill: "generate_browser_extension_finding",
      input_from: "score",
    },
  ],
};
