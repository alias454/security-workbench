import { describe, expect, it } from "vitest";
import { skills, workflows } from "../src/index.js";

describe("plugin-packages", () => {
  it("owns package parsing and review skills", () => {
    expect(skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_package_json",
      "parse_lockfiles",
      "review_package",
    ]);
  });

  it("owns package manifest and lockfile workflows", () => {
    expect(workflows.map((workflow) => workflow.name)).toEqual([
      "package_manifest_review",
      "lockfile_review",
    ]);
  });
});
