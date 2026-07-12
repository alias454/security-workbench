import { describe, expect, it } from "vitest";

import { browserExtensionReviewWorkflow, skills, workflows } from "../src/index.js";

describe("plugin-browser-extension", () => {
  it("owns the complete browser extension skill chain", () => {
    expect(skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_browser_extension_manifest",
      "review_browser_extension_permissions",
      "score_browser_extension_risk",
      "generate_browser_extension_finding",
    ]);
  });

  it("owns the browser extension review workflow", () => {
    expect(workflows).toEqual([browserExtensionReviewWorkflow]);
    expect(browserExtensionReviewWorkflow.name).toBe("browser_extension_review");
    expect(browserExtensionReviewWorkflow.steps).toEqual([
      { id: "parse", skill: "parse_browser_extension_manifest" },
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
    ]);
  });
});
