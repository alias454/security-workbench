import { describe, expect, it } from "vitest";

import {
  officialPluginProfiles,
  officialPluginRuntimes,
} from "../src/pluginProfiles.js";

describe("official plugin runtime ownership", () => {
  it("registers browser extension skills and workflow under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-browser-extension",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_browser_extension_manifest",
      "review_browser_extension_permissions",
      "score_browser_extension_risk",
      "generate_browser_extension_finding",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "browser_extension_review",
    ]);
  });

  it("includes the domain plugin in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-browser-extension");
    expect(minimalProfile?.plugins).not.toContain("plugin-browser-extension");
  });
});
