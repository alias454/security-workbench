import { describe, expect, it } from "vitest";
import type { ResolvedWorkspacePluginRecord } from "@security-workbench/core";
import type { PluginManifest } from "@security-workbench/schemas";
import { formatPluginDescription } from "../src/pluginDescribeFormat.js";

function manifest(overrides: Partial<PluginManifest> = {}): PluginManifest {
  return {
    manifest_version: "1",
    name: "plugin-example",
    package_name: "@security-workbench/plugin-example",
    version: "0.1.0",
    description: "Example local plugin.",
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
      notes: ["Local-only plugin."],
    },
    skills: [
      {
        name: "parse_example",
        category: "parser",
        description: "Parse example artifacts.",
        entrypoint: "parseExampleSkill",
      },
    ],
    workflows: [
      {
        name: "example_review",
        description: "Review example artifacts.",
        entrypoint: "exampleReviewWorkflow",
      },
    ],
    docs: "docs/plugins/plugin-example.md",
    owned_paths: ["plugins/plugin-example"],
    dependencies: ["@security-workbench/schemas"],
    ...overrides,
  };
}

function record(overrides: Partial<ResolvedWorkspacePluginRecord> = {}): ResolvedWorkspacePluginRecord {
  return {
    directory_name: "plugin-example",
    plugin_directory: "plugins/plugin-example",
    manifest_path: "plugins/plugin-example/plugin.security-workbench.json",
    valid: true,
    state: "enabled",
    enabled: true,
    status_source: "profile:default",
    selection_reason: "profile",
    configured_enabled: false,
    configured_disabled: false,
    configured_state: "profile",
    explicitly_enabled: false,
    explicitly_disabled: false,
    invocation_override: "none",
    selection_notes: ["Plugin included by profile default."],
    profile_name: "default",
    profile_included: true,
    errors: [],
    manifest: manifest(),
    ...overrides,
  };
}

describe("formatPluginDescription", () => {
  it("formats a plugin detail card using established describe sections", () => {
    const output = formatPluginDescription(record(), { format: "table" });

    expect(output).toContain("plugin-example");
    expect(output).toContain("Status: enabled");
    expect(output).toContain("Status source: profile:default");
    expect(output).toContain("Configured state: profile");
    expect(output).toContain("Invocation override: none");
    expect(output).toContain("Valid: true");
    expect(output).toContain("Profile: default");
    expect(output).toContain("Profile state: enabled");
    expect(output).toContain("Effective enabled: true");
    expect(output).toContain("Package: @security-workbench/plugin-example");
    expect(output).toContain("Quality: beta");
    expect(output).toContain("Summary");
    expect(output).toContain("Permissions");
    expect(output).toContain("Exposure");
    expect(output).toContain("Skills");
    expect(output).toContain("parse_example [parser]");
    expect(output).toContain("Workflows");
    expect(output).toContain("example_review");
    expect(output).toContain("Dependencies");
    expect(output).toContain("Documentation");
  });

  it("formats structured JSON output", () => {
    const parsed = JSON.parse(formatPluginDescription(record(), { format: "json" })) as Record<string, unknown>;

    expect(parsed.state).toBe("enabled");
    expect(parsed.status_source).toBe("profile:default");
    expect(parsed.configured_state).toBe("profile");
    expect(parsed.invocation_override).toBe("none");
    expect(parsed.enabled).toBe(true);
    expect(parsed.valid).toBe(true);
    expect(parsed.profile_name).toBe("default");
    expect(parsed.profile_included).toBe(true);
    expect(parsed.directory_name).toBe("plugin-example");
    expect(parsed.manifest).toMatchObject({
      name: "plugin-example",
      package_name: "@security-workbench/plugin-example",
      version: "0.1.0",
      trust_tier: "official",
      quality_label: "beta",
    });
  });

  it("formats TSV output as key/value rows", () => {
    const output = formatPluginDescription(record(), { format: "tsv" });

    expect(output).toContain("Name\tplugin-example");
    expect(output).toContain("Status\tenabled");
    expect(output).toContain("Status source\tprofile:default");
    expect(output).toContain("Effective enabled\ttrue");
    expect(output).toContain("Valid\ttrue");
    expect(output).toContain("Profile\tdefault");
    expect(output).toContain("Profile included\ttrue");
    expect(output).toContain("Quality label\tbeta");
    expect(output).toContain("Skills\tparse_example [parser]");
  });

  it("describes invalid plugins without a parsed manifest", () => {
    const invalid = record({
      directory_name: "broken-plugin",
      plugin_directory: "plugins/broken-plugin",
      manifest_path: "plugins/broken-plugin/plugin.security-workbench.json",
      valid: false,
      state: "missing_or_invalid_manifest",
      enabled: false,
      status_source: "invalid",
      selection_reason: "invalid",
      selection_notes: ["Plugin manifest is missing."],
      errors: ["Plugin manifest is missing."],
      manifest: undefined,
    });

    const output = formatPluginDescription(invalid, { format: "table" });
    expect(output).toContain("broken-plugin");
    expect(output).toContain("Status: missing_or_invalid_manifest");
    expect(output).toContain("Valid: false");
    expect(output).toContain("Diagnostics");
    expect(output).toContain("Plugin manifest is missing.");
  });

  it("sanitizes plugin-authored text in human-readable output", () => {
    const hostile = record({
      manifest: manifest({
        description: "Visit https://evil.example.com \u001b[31mred",
        exposure: {
          surfaces: ["cli"],
          default_exposure: "enabled",
          hosted_default: "allowlist_only",
          notes: ["Contact attacker@example.com"],
        },
      }),
    });

    const output = formatPluginDescription(hostile, { format: "table" });
    expect(output).toContain("hxxps://evil[.]example[.]com");
    expect(output).toContain("attacker[@]example[.]com");
    expect(output).not.toContain("\u001b");
  });
});
