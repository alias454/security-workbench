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
import coreUtilitiesManifest from "../../../plugins/core-utilities/plugin.security-workbench.json" with { type: "json" };
import pluginBrowserExtensionManifest from "../../../plugins/plugin-browser-extension/plugin.security-workbench.json" with { type: "json" };
import pluginCertificatesManifest from "../../../plugins/plugin-certificates/plugin.security-workbench.json" with { type: "json" };
import pluginEmailManifest from "../../../plugins/plugin-email/plugin.security-workbench.json" with { type: "json" };
import pluginMacOuiManifest from "../../../plugins/plugin-mac-oui/plugin.security-workbench.json" with { type: "json" };
import pluginNetworkRegistriesManifest from "../../../plugins/plugin-network-registries/plugin.security-workbench.json" with { type: "json" };
import pluginPackagesManifest from "../../../plugins/plugin-packages/plugin.security-workbench.json" with { type: "json" };
import pluginScannerNormalizeManifest from "../../../plugins/plugin-scanner-normalize/plugin.security-workbench.json" with { type: "json" };
import pluginSbomManifest from "../../../plugins/plugin-sbom/plugin.security-workbench.json" with { type: "json" };
import pluginUrlTriageManifest from "../../../plugins/plugin-url-triage/plugin.security-workbench.json" with { type: "json" };

const officialManifests = [
  coreUtilitiesManifest,
  coreParsersManifest,
  pluginBrowserExtensionManifest,
  pluginCertificatesManifest,
  pluginScannerNormalizeManifest,
  pluginNetworkRegistriesManifest,
  pluginPackagesManifest,
  pluginSbomManifest,
  pluginMacOuiManifest,
  pluginUrlTriageManifest,
  pluginEmailManifest,
  coreReviewersManifest,
  coreOutputManifest,
] as const;

const expectedSkillCounts = new Map<string, number>([
  ["core-utilities", 38],
  ["core-parsers", 5],
  ["plugin-browser-extension", 4],
  ["plugin-certificates", 2],
  ["plugin-scanner-normalize", 12],
  ["plugin-network-registries", 12],
  ["plugin-packages", 3],
  ["plugin-sbom", 2],
  ["plugin-mac-oui", 4],
  ["plugin-url-triage", 3],
  ["plugin-email", 2],
  ["core-reviewers", 2],
  ["core-output", 3],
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
      "plugin-certificates",
      "plugin-scanner-normalize",
      "plugin-network-registries",
      "plugin-packages",
      "plugin-sbom",
      "plugin-mac-oui",
      "plugin-url-triage",
      "plugin-email",
      "core-reviewers",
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

  it("declares SBOM review workflow ownership in the domain plugin", () => {
    assertManifestShape(pluginSbomManifest);

    expect(pluginSbomManifest.workflows).toHaveLength(1);
    expect(pluginSbomManifest.workflows[0]?.name).toBe("sbom_review");
    expect(pluginSbomManifest.workflows[0]?.entrypoint).toBe(
      "sbomReviewWorkflow",
    );
  });

  it("declares package review workflow ownership in the domain plugin", () => {
    assertManifestShape(pluginPackagesManifest);

    expect(
      pluginPackagesManifest.workflows?.map((workflow) => workflow.name),
    ).toEqual(["package_manifest_review", "lockfile_review"]);
    expect(
      pluginPackagesManifest.workflows?.map((workflow) => workflow.entrypoint),
    ).toEqual(["packageManifestReviewWorkflow", "lockfileReviewWorkflow"]);
  });

  it("declares certificate review workflow ownership in the domain plugin", () => {
    assertManifestShape(pluginCertificatesManifest);

    expect(pluginCertificatesManifest.workflows).toHaveLength(1);
    expect(pluginCertificatesManifest.workflows[0]?.name).toBe(
      "certificate_review",
    );
    expect(pluginCertificatesManifest.workflows[0]?.entrypoint).toBe(
      "certificateReviewWorkflow",
    );
  });

  it("declares scanner normalization workflow ownership in the domain plugin", () => {
    assertManifestShape(pluginScannerNormalizeManifest);

    expect(pluginScannerNormalizeManifest.workflows).toHaveLength(1);
    expect(pluginScannerNormalizeManifest.workflows[0]?.name).toBe(
      "static_analysis_triage",
    );
    expect(pluginScannerNormalizeManifest.workflows[0]?.entrypoint).toBe(
      "staticAnalysisTriageWorkflow",
    );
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
