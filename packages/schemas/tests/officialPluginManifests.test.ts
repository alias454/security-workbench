import { describe, expect, it } from "vitest";
import {
  validatePluginManifest,
  validatePluginManifestEntrypoints,
  validateUniquePluginSkillNames,
  type PluginManifest,
} from "../src/index.js";

import coreOutputManifest from "../../../plugins/core-output/plugin.security-workbench.json" with { type: "json" };
import coreParsersManifest from "../../../plugins/core-parsers/plugin.security-workbench.json" with { type: "json" };
import coreReviewersManifest from "../../../plugins/core-reviewers/plugin.security-workbench.json" with { type: "json" };
import coreScoringManifest from "../../../plugins/core-scoring/plugin.security-workbench.json" with { type: "json" };
import coreUtilitiesManifest from "../../../plugins/core-utilities/plugin.security-workbench.json" with { type: "json" };
import pluginBrowserExtensionManifest from "../../../plugins/plugin-browser-extension/plugin.security-workbench.json" with { type: "json" };
import pluginMacOuiManifest from "../../../plugins/plugin-mac-oui/plugin.security-workbench.json" with { type: "json" };
import pluginNetworkRegistriesManifest from "../../../plugins/plugin-network-registries/plugin.security-workbench.json" with { type: "json" };

const officialManifests = [
  coreUtilitiesManifest,
  coreParsersManifest,
  pluginBrowserExtensionManifest,
  pluginNetworkRegistriesManifest,
  pluginMacOuiManifest,
  coreReviewersManifest,
  coreScoringManifest,
  coreOutputManifest,
] as const;

const expectedSkillCounts = new Map<string, number>([
  ["core-utilities", 41],
  ["core-parsers", 18],
  ["plugin-browser-extension", 4],
  ["plugin-network-registries", 12],
  ["plugin-mac-oui", 4],
  ["core-reviewers", 8],
  ["core-scoring", 1],
  ["core-output", 4],
]);

function assertManifestShape(manifest: unknown): asserts manifest is PluginManifest {
  const result = validatePluginManifest(manifest);

  expect(result.errors).toEqual([]);
  expect(result.valid).toBe(true);
}

function validatedOfficialManifests(): readonly PluginManifest[] {
  for (const manifest of officialManifests) {
    assertManifestShape(manifest);
  }

  return officialManifests as readonly PluginManifest[];
}

describe("official plugin manifests", () => {
  it("validates every first-party workspace plugin manifest", () => {
    for (const manifest of officialManifests) {
      assertManifestShape(manifest);
    }
  });

  it("declares the expected first-party plugin set", () => {
    expect(officialManifests.map((manifest) => manifest.name)).toEqual([
      "core-utilities",
      "core-parsers",
      "plugin-browser-extension",
      "plugin-network-registries",
      "plugin-mac-oui",
      "core-reviewers",
      "core-scoring",
      "core-output",
    ]);
  });

  it("keeps official manifests local-only and allowlist-only outside CLI", () => {
    for (const manifest of officialManifests) {
      assertManifestShape(manifest);

      expect(manifest.trust_tier).toBe("official");
      expect(manifest.quality_label).toBe("beta");
      expect(manifest.capability_modes).toEqual(["local"]);
      expect(manifest.permissions).toEqual({
        network: "none",
        filesystem: "none",
        sends: [],
        persists: false,
        runs_external_binaries: false,
      });
      expect(manifest.exposure.surfaces).toEqual(["cli"]);
      expect(manifest.exposure.default_exposure).toBe("enabled");
      expect(manifest.exposure.hosted_default).toBe("allowlist_only");
    }
  });

  it("matches current plugin skill inventories", () => {
    for (const manifest of officialManifests) {
      assertManifestShape(manifest);

      const expectedCount = expectedSkillCounts.get(manifest.name);
      expect(expectedCount, `missing expected count for ${manifest.name}`).toBeDefined();
      expect(manifest.skills).toHaveLength(expectedCount as number);
    }

    const totalSkills = officialManifests.reduce((count, manifest) => count + manifest.skills.length, 0);
    expect(totalSkills).toBe(92);
  });

  it("declares browser extension workflow ownership in the domain plugin", () => {
    assertManifestShape(pluginBrowserExtensionManifest);

    expect(pluginBrowserExtensionManifest.workflows).toHaveLength(1);
    expect(pluginBrowserExtensionManifest.workflows[0]?.name).toBe(
      "browser_extension_review",
    );
    expect(pluginBrowserExtensionManifest.workflows[0]?.entrypoint).toBe(
      "browserExtensionReviewWorkflow",
    );
  });

  it("validates official manifest entrypoint declarations", () => {
    for (const manifest of officialManifests) {
      const result = validatePluginManifestEntrypoints(manifest);

      expect(result.errors).toEqual([]);
      expect(result.valid).toBe(true);
    }
  });

  it("declares unique skill names across official manifests", () => {
    const result = validateUniquePluginSkillNames(validatedOfficialManifests());

    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });
});
