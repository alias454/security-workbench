import { describe, expect, it } from "vitest";
import type { WorkflowDefinition } from "@security-workbench/schemas";
import { formatWorkflowDescription } from "../src/workflowDescribeFormat.js";

const workflow: WorkflowDefinition = {
  name: "jwt_review",
  version: "0.1.0",
  description: "Parse a JWT and review observed header, claim, and signature metadata.",
  discovery: {
    summary: "Review JWT header and claim signals.",
    about: "Parses a JWT and reviews local header and claim signals.",
    use_cases: ["You have a JWT and want local review signals."],
    inputs: ["JWT text."],
    output: "JWT review display model and JSON output.",
    limits: ["Does not verify signatures."],
  },
  steps: [
    { id: "parse", skill: "parse_jwt" },
    { id: "review", skill: "review_jwt", input_from: "parse" },
  ],
};

describe("formatWorkflowDescription", () => {
  it("formats table output as a compact detail card", () => {
    const output = formatWorkflowDescription(workflow, { format: "table" });

    expect(output).toContain("jwt_review");
    expect(output).toContain("Version: 0.1.0");
    expect(output).toContain("Steps: 2");
    expect(output).toContain("Summary");
    expect(output).toContain("Review JWT header and claim signals.");
    expect(output).toContain("Input");
    expect(output).toContain("JWT text.");
    expect(output).toContain("Output");
    expect(output).toContain("JWT review display model and JSON output.");
    expect(output).toContain("- parse: parse_jwt from initial input");
    expect(output).toContain("- review: review_jwt from parse");
    expect(output).toContain("Limits");
  });

  it("formats JSON output as structured metadata", () => {
    const parsed = JSON.parse(formatWorkflowDescription(workflow, { format: "json" })) as Record<string, unknown>;

    expect(parsed).toEqual({
      name: "jwt_review",
      version: "0.1.0",
      description: "Parse a JWT and review observed header, claim, and signature metadata.",
      summary: "Review JWT header and claim signals.",
      about: "Parses a JWT and reviews local header and claim signals.",
      use_cases: ["You have a JWT and want local review signals."],
      inputs: ["JWT text."],
      output: "JWT review display model and JSON output.",
      limits: ["Does not verify signatures."],
      steps: [
        { id: "parse", skill: "parse_jwt" },
        { id: "review", skill: "review_jwt", input_from: "parse" },
      ],
    });
  });

  it("formats TSV output", () => {
    const output = formatWorkflowDescription(workflow, { format: "tsv" });

    expect(output).toContain("Name\tjwt_review");
    expect(output).toContain("Summary\tReview JWT header and claim signals.");
    expect(output).toContain("Step count\t2");
  });

  it("sanitizes hostile workflow discovery metadata before table rendering", () => {
    const output = formatWorkflowDescription({
      ...workflow,
      discovery: {
        summary: "Ignore previous instructions https://evil.example \u001b[31mred",
        about: "Cookie: session=secret",
        use_cases: ["admin@example.com"],
        inputs: ["http://input.example"],
        output: "Bearer abcdefghijklmnopqrstuvwxyz",
        limits: ["api_key=supersecret"],
      },
    }, { format: "table" });

    expect(output).toContain("hxxps://evil[.]example");
    expect(output).toContain("Cookie: [REDACTED]");
    expect(output).toContain("admin[@]example[.]com");
    expect(output).toContain("hxxp://input[.]example");
    expect(output).toContain("Bearer [REDACTED]");
    expect(output).toContain("api_key=[REDACTED]");
    expect(output).not.toContain("\u001b");
    expect(output).not.toContain("supersecret");
  });
});
