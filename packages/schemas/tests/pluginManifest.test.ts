import { describe, expect, it } from "vitest";
import {
  assertValidPluginManifest,
  findDuplicatePluginSkillNames,
  isPluginCapabilityMode,
  isPluginManifestVersion,
  isPluginQualityLabel,
  isPluginState,
  isPluginTrustTier,
  pluginCapabilityModeValues,
  pluginManifestVersionValues,
  pluginQualityLabelValues,
  pluginStateValues,
  pluginTrustTierValues,
  validatePluginManifest,
  validatePluginManifestEntrypoints,
  validateUniquePluginSkillNames,
  type PluginManifest,
} from "../src/index.js";

const baseManifest: PluginManifest = {
  manifest_version: "1",
  name: "plugin-example",
  package_name: "@security-workbench/plugin-example",
  version: "0.1.0",
  description: "Example first-party plugin manifest.",
  entrypoint: "dist/index.js",
  trust_tier: "official",
  quality_label: "beta",
  capability_modes: ["local"],
  permissions: {
    network: "none",
    filesystem: "none",
    sends: [],
    persists: false,
    runs_external_binaries: false,
  },
  exposure: {
    surfaces: ["cli"],
    default_exposure: "enabled",
    hosted_default: "allowlist_only",
    notes: ["Local deterministic plugin."],
  },
  skills: [
    {
      name: "parse_example",
      category: "parser",
      description: "Parse an example artifact.",
      entrypoint: "parseExample",
    },
  ],
  workflows: [
    {
      name: "example_review",
      description: "Review an example artifact.",
      entrypoint: "exampleReviewWorkflow",
    },
  ],
  docs: "docs/plugins/plugin-example.md",
  owned_paths: ["plugins/plugin-example"],
  dependencies: ["@security-workbench/schemas"],
};

describe("plugin manifest contracts", () => {
  it("exports stable plugin manifest vocabularies", () => {
    expect(pluginManifestVersionValues).toEqual(["1"]);
    expect(pluginTrustTierValues).toEqual(["official", "workspace", "local", "third_party", "unreviewed"]);
    expect(pluginQualityLabelValues).toEqual(["stable", "beta", "experimental", "deprecated"]);
    expect(pluginStateValues).toEqual(["enabled", "disabled", "invalid", "blocked_by_policy", "missing_or_invalid_manifest"]);
    expect(pluginCapabilityModeValues).toEqual([
      "local",
      "network-direct",
      "provider",
      "active",
      "filesystem-read",
      "filesystem-write",
      "external-binary",
      "persistence",
      "explicit-opt-in",
    ]);
  });

  it("provides narrow runtime guards for plugin manifest vocabularies", () => {
    expect(isPluginManifestVersion("1")).toBe(true);
    expect(isPluginManifestVersion("2")).toBe(false);
    expect(isPluginTrustTier("official")).toBe(true);
    expect(isPluginTrustTier("trusted")).toBe(false);
    expect(isPluginQualityLabel("beta")).toBe(true);
    expect(isPluginQualityLabel("preview")).toBe(false);
    expect(isPluginState("blocked_by_policy")).toBe(true);
    expect(isPluginState("blocked")).toBe(false);
    expect(isPluginCapabilityMode("network-direct")).toBe(true);
    expect(isPluginCapabilityMode("networked")).toBe(false);
  });

  it("accepts a valid local first-party plugin manifest", () => {
    const result = validatePluginManifest(baseManifest);

    expect(result).toEqual({ valid: true, errors: [] });
    expect(() => assertValidPluginManifest(baseManifest)).not.toThrow();
  });

  it("rejects missing required manifest fields and invalid enum values", () => {
    const result = validatePluginManifest({
      ...baseManifest,
      manifest_version: "2",
      name: "",
      trust_tier: "trusted",
      quality_label: "preview",
      capability_modes: ["local", "networked"],
      skills: [
        {
          name: "parse_example",
          category: "generator",
          description: "Invalid category.",
          entrypoint: "parseExample",
        },
      ],
    });

    expect(result.valid).toBe(false);
    expect(result.errors).toContain("Plugin manifest_version must be one of: 1.");
    expect(result.errors).toContain("Plugin name must be a non-empty string.");
    expect(result.errors).toContain("Plugin trust_tier must be one of: official, workspace, local, third_party, unreviewed.");
    expect(result.errors).toContain("Plugin quality_label must be one of: stable, beta, experimental, deprecated.");
    expect(result.errors).toContain("Plugin capability_modes[1] must be a supported capability mode.");
    expect(result.errors).toContain("Plugin skills[0].category must be a supported skill category.");
  });

  it("rejects malformed permissions, exposure, skills, and workflows", () => {
    const result = validatePluginManifest({
      ...baseManifest,
      permissions: {
        network: "yes",
        filesystem: "all",
        sends: "internet",
        persists: "false",
        runs_external_binaries: "false",
      },
      exposure: {
        surfaces: ["cli", "shell"],
        default_exposure: "public",
        hosted_default: "public",
        notes: "nope",
      },
      skills: [],
      workflows: [
        {
          name: "",
          description: "",
          entrypoint: "",
        },
      ],
      owned_paths: "plugins/plugin-example",
      dependencies: ["@security-workbench/schemas", 7],
      docs: "",
    });

    expect(result.valid).toBe(false);
    expect(result.errors).toContain("Plugin permissions.network must be one of: none, optional, required.");
    expect(result.errors).toContain("Plugin permissions.filesystem must be one of: none, read_input_only, read_write.");
    expect(result.errors).toContain("Plugin permissions.sends must be an array of strings.");
    expect(result.errors).toContain("Plugin permissions.persists must be a boolean.");
    expect(result.errors).toContain("Plugin permissions.runs_external_binaries must be a boolean.");
    expect(result.errors).toContain("Plugin exposure.surfaces[1] must be one of: cli, api, web, mcp.");
    expect(result.errors).toContain("Plugin exposure.default_exposure must be one of: enabled, disabled, allowlist_only.");
    expect(result.errors).toContain("Plugin exposure.hosted_default must be one of: enabled, disabled, allowlist_only.");
    expect(result.errors).toContain("Plugin exposure.notes must be an array of strings.");
    expect(result.errors).toContain("Plugin skills must be a non-empty array.");
    expect(result.errors).toContain("Plugin workflows[0].name must be a non-empty string.");
    expect(result.errors).toContain("Plugin workflows[0].description must be a non-empty string.");
    expect(result.errors).toContain("Plugin workflows[0].entrypoint must be a non-empty string.");
    expect(result.errors).toContain("Plugin owned_paths must be an array of strings.");
    expect(result.errors).toContain("Plugin dependencies must be an array of strings.");
    expect(result.errors).toContain("Plugin docs must be a non-empty string when provided.");
  });



  it("validates manifest entrypoint declarations without loading plugin code", () => {
    expect(validatePluginManifestEntrypoints(baseManifest)).toEqual({ valid: true, errors: [] });

    const result = validatePluginManifestEntrypoints({
      ...baseManifest,
      entrypoint: "../dist/index.js",
      skills: [
        {
          name: "parse_example",
          category: "parser",
          description: "Parse an example artifact.",
          entrypoint: "../parseExample",
        },
      ],
      workflows: [
        {
          name: "example_review",
          description: "Review an example artifact.",
          entrypoint: "example-review",
        },
      ],
    });

    expect(result.valid).toBe(false);
    expect(result.errors).toContain("Plugin entrypoint must be a relative JavaScript entrypoint path without traversal.");
    expect(result.errors).toContain("Plugin skills[0].entrypoint must be an exported symbol name.");
    expect(result.errors).toContain("Plugin workflows[0].entrypoint must be an exported symbol name.");
  });

  it("rejects URL-like and scheme-bearing plugin entrypoint paths", () => {
    for (const entrypoint of [
      "data:text/javascript,export default {}.js",
      "file:/tmp/plugin.js",
      "node:test.js",
      "C:/plugin.js",
      "https://example.invalid/plugin.js",
    ]) {
      const result = validatePluginManifestEntrypoints({
        ...baseManifest,
        entrypoint,
      });

      expect(result.valid).toBe(false);
      expect(result.errors).toContain(
        "Plugin entrypoint must be a relative JavaScript entrypoint path without traversal."
      );
    }
  });

  it("detects duplicate skill names across plugin manifests", () => {
    const duplicateManifest: PluginManifest = {
      ...baseManifest,
      name: "plugin-duplicate",
      package_name: "@security-workbench/plugin-duplicate",
      skills: [
        {
          name: "parse_example",
          category: "parser",
          description: "Duplicate parser declaration.",
          entrypoint: "parseDuplicateExample",
        },
      ],
    };

    expect(findDuplicatePluginSkillNames([baseManifest])).toEqual([]);
    expect(findDuplicatePluginSkillNames([baseManifest, duplicateManifest])).toEqual([
      {
        name: "parse_example",
        plugins: ["plugin-duplicate", "plugin-example"],
      },
    ]);

    expect(validateUniquePluginSkillNames([baseManifest])).toEqual({ valid: true, errors: [] });
    expect(validateUniquePluginSkillNames([baseManifest, duplicateManifest])).toEqual({
      valid: false,
      errors: ["Plugin skill parse_example is declared by multiple plugins: plugin-duplicate, plugin-example."],
    });
  });

  it("fails closed for non-object manifests", () => {
    expect(validatePluginManifest(null)).toEqual({
      valid: false,
      errors: ["Plugin manifest must be an object."],
    });
  });
});
