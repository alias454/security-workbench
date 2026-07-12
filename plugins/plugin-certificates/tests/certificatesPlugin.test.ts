import { describe, expect, it } from "vitest";
import { skills, workflows } from "../src/index.js";

const expectedNames = [
  "parse_pem_certificate",
  "review_certificate",
];

describe("plugin-certificates", () => {
  it("registers certificate domain skills and workflow", () => {
    expect(skills.map((skill) => skill.metadata.name)).toEqual(expectedNames);
    expect(workflows.map((workflow) => workflow.name)).toEqual([
      "certificate_review",
    ]);
  });

  it("keeps every skill deterministic and local-only", () => {
    for (const skill of skills) {
      expect(skill.metadata.execution).toEqual({
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      });
      expect(skill.metadata.permissions).toEqual({
        network: "none",
        filesystem: "none",
        sends: [],
        persists: false,
        runs_external_binaries: false,
      });
    }
  });
});
