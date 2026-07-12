import { describe, expect, it } from "vitest";
import type { PluginManifest, PluginProfileDefinition } from "@security-workbench/schemas";
import {
  resolveLocalPluginSelection,
  resolvePluginProfile,
  type WorkspacePluginDiscoveryRecord,
} from "../src/index.js";

function manifest(name: string): PluginManifest {
  return {
    manifest_version: "1",
    name,
    package_name: `@security-workbench/${name}`,
    version: "0.1.0",
    description: `${name} plugin`,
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
      notes: [],
    },
    skills: [
      {
        name: `skill_${name}`,
        category: "transform",
        description: "Example skill.",
        entrypoint: "exampleSkill",
      },
    ],
  };
}

function record(name: string): WorkspacePluginDiscoveryRecord {
  return {
    directory_name: name,
    plugin_directory: `/workspace/plugins/${name}`,
    manifest_path: `/workspace/plugins/${name}/plugin.security-workbench.json`,
    valid: true,
    errors: [],
    manifest: manifest(name),
  };
}

const records = [record("plugin-a"), record("plugin-b")];
const profiles: readonly PluginProfileDefinition[] = [
  {
    name: "default",
    description: "All plugins.",
    plugins: ["plugin-a", "plugin-b"],
  },
  {
    name: "minimal",
    description: "Only plugin A.",
    plugins: ["plugin-a"],
  },
];

describe("resolvePluginProfile", () => {
  it("resolves deterministic profile membership without changing discovery validity", () => {
    const result = resolvePluginProfile(records, profiles, "minimal");

    expect(result.profile).toEqual(profiles[1]);
    expect(result.plugins.map((plugin) => ({
      name: plugin.manifest?.name,
      profile: plugin.profile_name,
      included: plugin.profile_included,
      valid: plugin.valid,
    }))).toEqual([
      { name: "plugin-a", profile: "minimal", included: true, valid: true },
      { name: "plugin-b", profile: "minimal", included: false, valid: true },
    ]);
  });

  it("rejects unknown profile names", () => {
    expect(() => resolvePluginProfile(records, profiles, "unknown")).toThrow(
      "Unknown plugin profile: unknown",
    );
  });

  it("rejects stale profile plugin references", () => {
    expect(() => resolvePluginProfile(records, [
      {
        name: "stale",
        description: "Stale profile.",
        plugins: ["plugin-missing"],
      },
    ], "stale")).toThrow(
      "Plugin profile stale references unknown workspace plugin: plugin-missing",
    );
  });

  it("rejects duplicate profile names and duplicate plugin entries", () => {
    expect(() => resolvePluginProfile(records, [profiles[0], profiles[0]], "default")).toThrow(
      "Duplicate plugin profile name: default",
    );

    expect(() => resolvePluginProfile(records, [
      {
        name: "duplicate",
        description: "Duplicate membership.",
        plugins: ["plugin-a", "plugin-a"],
      },
    ], "duplicate")).toThrow(
      "Plugin profile duplicate contains duplicate plugin: plugin-a",
    );
  });

  it("enforces bounded profile counts and membership sizes", () => {
    expect(() => resolvePluginProfile(records, profiles, "default", { max_profiles: 1 })).toThrow(
      "Plugin profile count exceeds maximum of 1.",
    );

    expect(() => resolvePluginProfile(records, profiles, "default", { max_plugins_per_profile: 1 })).toThrow(
      "Plugin profile default exceeds maximum of 1 plugins.",
    );
  });
});

describe("resolveLocalPluginSelection", () => {
  it("uses profile membership as the default effective state", () => {
    const profiled = resolvePluginProfile(records, profiles, "minimal").plugins;
    const selected = resolveLocalPluginSelection(profiled);

    expect(selected.map((plugin) => ({
      name: plugin.manifest?.name,
      state: plugin.state,
      enabled: plugin.enabled,
      reason: plugin.selection_reason,
    }))).toEqual([
      { name: "plugin-a", state: "enabled", enabled: true, reason: "profile" },
      { name: "plugin-b", state: "disabled", enabled: false, reason: "profile" },
    ]);
  });

  it("applies explicit enable and disable overrides with disable winning", () => {
    const profiled = resolvePluginProfile(records, profiles, "minimal").plugins;
    const selected = resolveLocalPluginSelection(profiled, {
      enable_plugins: ["plugin-b", "plugin-a"],
      disable_plugins: ["plugin-a"],
    });

    expect(selected.map((plugin) => ({
      name: plugin.manifest?.name,
      state: plugin.state,
      reason: plugin.selection_reason,
      notes: plugin.selection_notes,
    }))).toEqual([
      {
        name: "plugin-a",
        state: "disabled",
        reason: "explicit_disable",
        notes: ["Invocation disable overrides invocation enable."],
      },
      {
        name: "plugin-b",
        state: "enabled",
        reason: "explicit_enable",
        notes: ["Plugin enabled by invocation override."],
      },
    ]);
  });

  it("applies persisted configuration before invocation overrides", () => {
    const profiled = resolvePluginProfile(records, profiles, "minimal").plugins;
    const selected = resolveLocalPluginSelection(profiled, {
      configured_enable_plugins: ["plugin-b"],
      configured_disable_plugins: ["plugin-a"],
      enable_plugins: ["plugin-a"],
      disable_plugins: ["plugin-b"],
    });

    expect(selected.map((plugin) => ({
      name: plugin.manifest?.name,
      state: plugin.state,
      configured: plugin.configured_state,
      invocation: plugin.invocation_override,
      source: plugin.status_source,
      reason: plugin.selection_reason,
    }))).toEqual([
      {
        name: "plugin-a",
        state: "enabled",
        configured: "disabled",
        invocation: "enable",
        source: "command-line",
        reason: "explicit_enable",
      },
      {
        name: "plugin-b",
        state: "disabled",
        configured: "enabled",
        invocation: "disable",
        source: "command-line",
        reason: "explicit_disable",
      },
    ]);
  });

  it("uses persisted configuration when no invocation override is present", () => {
    const profiled = resolvePluginProfile(records, profiles, "minimal").plugins;
    const selected = resolveLocalPluginSelection(profiled, {
      configured_enable_plugins: ["plugin-b"],
      configured_disable_plugins: ["plugin-a"],
    });

    expect(selected.map((plugin) => ({
      name: plugin.manifest?.name,
      state: plugin.state,
      configured: plugin.configured_state,
      source: plugin.status_source,
      reason: plugin.selection_reason,
    }))).toEqual([
      {
        name: "plugin-a",
        state: "disabled",
        configured: "disabled",
        source: "local-config",
        reason: "configured_disable",
      },
      {
        name: "plugin-b",
        state: "enabled",
        configured: "enabled",
        source: "local-config",
        reason: "configured_enable",
      },
    ]);
  });

  it("never enables an invalid plugin", () => {
    const invalidRecord: WorkspacePluginDiscoveryRecord = {
      ...record("plugin-b"),
      valid: false,
      errors: ["Invalid manifest."],
    };
    const profiled = resolvePluginProfile(
      [record("plugin-a"), invalidRecord],
      profiles,
      "default",
    ).plugins;
    const selected = resolveLocalPluginSelection(profiled, {
      enable_plugins: ["plugin-b"],
    });

    expect(selected[1]).toMatchObject({
      state: "invalid",
      enabled: false,
      explicitly_enabled: true,
      selection_reason: "invalid",
      selection_notes: ["Invalid manifest."],
    });
  });

  it("rejects unknown and duplicate local overrides", () => {
    const profiled = resolvePluginProfile(records, profiles, "default").plugins;

    expect(() => resolveLocalPluginSelection(profiled, {
      configured_enable_plugins: ["missing"],
    })).toThrow("configured_enable_plugins references unknown workspace plugin: missing");

    expect(() => resolveLocalPluginSelection(profiled, {
      enable_plugins: ["missing"],
    })).toThrow("enable_plugins references unknown workspace plugin: missing");

    expect(() => resolveLocalPluginSelection(profiled, {
      configured_disable_plugins: ["plugin-a", "plugin-a"],
    })).toThrow("configured_disable_plugins contains duplicate plugin: plugin-a");

    expect(() => resolveLocalPluginSelection(profiled, {
      disable_plugins: ["plugin-a", "plugin-a"],
    })).toThrow("disable_plugins contains duplicate plugin: plugin-a");
  });
});
