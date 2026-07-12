import { describe, expect, it } from "vitest";
import { skills } from "../src/index.js";

const expectedNames = [
  "extract_defanged_urls",
  "parse_url",
  "review_url",
];

describe("plugin-url-triage", () => {
  it("registers the URL triage domain skills", () => {
    expect(skills.map((skill) => skill.metadata.name)).toEqual(expectedNames);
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
