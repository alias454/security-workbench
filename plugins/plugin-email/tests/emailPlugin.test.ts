import { describe, expect, it } from "vitest";
import { skills } from "../src/index.js";

const expectedNames = [
  "parse_email_headers",
  "review_email_header",
];

describe("plugin-email", () => {
  it("registers the email domain skills", () => {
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
