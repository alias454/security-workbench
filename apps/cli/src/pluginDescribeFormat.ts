import type { ResolvedWorkspacePluginRecord } from "@security-workbench/core";
import type { PluginManifest } from "@security-workbench/schemas";
import type { CliListFormat } from "./args.js";
import { bulletLines, safeDiscoveryText, section } from "./discoveryFormat.js";

export interface PluginDescribeFormatOptions {
  format: CliListFormat;
}

interface DescribedPlugin {
  directory_name: string;
  plugin_directory: string;
  manifest_path: string;
  valid: boolean;
  state: string;
  enabled: boolean;
  status_source: string;
  selection_reason: string;
  configured_enabled: boolean;
  configured_disabled: boolean;
  configured_state: string;
  explicitly_enabled: boolean;
  explicitly_disabled: boolean;
  invocation_override: string;
  selection_notes: readonly string[];
  profile_name: string;
  profile_included: boolean;
  errors: readonly string[];
  manifest?: PluginManifest;
}

const MAX_CARD_SKILLS = 100;
const MAX_CARD_WORKFLOWS = 50;
const MAX_CARD_ITEMS = 50;

function toDescribedPlugin(record: ResolvedWorkspacePluginRecord): DescribedPlugin {
  return {
    directory_name: record.directory_name,
    plugin_directory: record.plugin_directory,
    manifest_path: record.manifest_path,
    valid: record.valid,
    state: record.state,
    enabled: record.enabled,
    status_source: record.status_source,
    selection_reason: record.selection_reason,
    configured_enabled: record.configured_enabled,
    configured_disabled: record.configured_disabled,
    configured_state: record.configured_state,
    explicitly_enabled: record.explicitly_enabled,
    explicitly_disabled: record.explicitly_disabled,
    invocation_override: record.invocation_override,
    selection_notes: [...record.selection_notes],
    profile_name: record.profile_name,
    profile_included: record.profile_included,
    errors: [...record.errors],
    ...(record.manifest === undefined ? {} : { manifest: record.manifest }),
  };
}

function displayValue(value: string | boolean | readonly string[]): string {
  if (Array.isArray(value)) {
    return value.length === 0 ? "[]" : value.join(", ");
  }

  return String(value);
}

function boundedItems(values: readonly string[], maxItems: number): string[] {
  const selected = values.slice(0, maxItems).map((value) => safeDiscoveryText(value, 240));
  if (values.length > maxItems) {
    selected.push(`[${values.length - maxItems} additional items omitted]`);
  }
  return selected;
}

function cardName(plugin: DescribedPlugin): string {
  return safeDiscoveryText(plugin.manifest?.name ?? plugin.directory_name, 120);
}

function formatCard(plugin: DescribedPlugin): string {
  const name = cardName(plugin);
  const manifest = plugin.manifest;
  const lines = [
    name,
    "-".repeat(name.length),
    "",
    `Status: ${safeDiscoveryText(plugin.state, 80)}`,
    `Status source: ${safeDiscoveryText(plugin.status_source, 80)}`,
    `Valid: ${plugin.valid}`,
    `Profile: ${safeDiscoveryText(plugin.profile_name, 120)}`,
    `Profile state: ${plugin.profile_included ? "enabled" : "disabled"}`,
    `Configured state: ${safeDiscoveryText(plugin.configured_state, 40)}`,
    `Invocation override: ${safeDiscoveryText(plugin.invocation_override, 40)}`,
    `Effective enabled: ${plugin.enabled}`,
    `Selection reason: ${safeDiscoveryText(plugin.selection_reason, 80)}`,
    `Directory: ${safeDiscoveryText(plugin.plugin_directory, 240)}`,
    `Manifest: ${safeDiscoveryText(plugin.manifest_path, 240)}`,
  ];

  if (manifest !== undefined) {
    const workflows = manifest.workflows ?? [];
    const dependencies = manifest.dependencies ?? [];
    const ownedPaths = manifest.owned_paths ?? [];

    lines.push(
      `Package: ${safeDiscoveryText(manifest.package_name, 160)}`,
      `Version: ${safeDiscoveryText(manifest.version, 40)}`,
      `Quality: ${safeDiscoveryText(manifest.quality_label, 40)}`,
      `Trust: ${safeDiscoveryText(manifest.trust_tier, 40)}`,
      `Entrypoint: ${safeDiscoveryText(manifest.entrypoint, 240)}`,
      `Capabilities: ${displayValue(boundedItems(manifest.capability_modes, MAX_CARD_ITEMS))}`,
      "",
      ...section("Summary", [safeDiscoveryText(manifest.description, 800)]),
      "",
      ...section("Permissions", [
        `Network: ${safeDiscoveryText(manifest.permissions.network, 40)}`,
        `Filesystem: ${safeDiscoveryText(manifest.permissions.filesystem, 40)}`,
        `Sends: ${displayValue(boundedItems(manifest.permissions.sends, MAX_CARD_ITEMS))}`,
        `Persists: ${manifest.permissions.persists}`,
        `External binaries: ${manifest.permissions.runs_external_binaries}`,
      ]),
      "",
      ...section("Exposure", [
        `Surfaces: ${displayValue(boundedItems(manifest.exposure.surfaces, MAX_CARD_ITEMS))}`,
        `Default: ${safeDiscoveryText(manifest.exposure.default_exposure, 40)}`,
        `Hosted default: ${safeDiscoveryText(manifest.exposure.hosted_default, 40)}`,
        ...bulletLines(boundedItems(manifest.exposure.notes, MAX_CARD_ITEMS)),
      ]),
    );

    const skillLines = manifest.skills
      .slice(0, MAX_CARD_SKILLS)
      .map((skill) =>
        `- ${safeDiscoveryText(skill.name, 120)} [${safeDiscoveryText(skill.category, 40)}]: ${safeDiscoveryText(skill.description, 240)}`
      );
    if (manifest.skills.length > MAX_CARD_SKILLS) {
      skillLines.push(`[${manifest.skills.length - MAX_CARD_SKILLS} additional skills omitted]`);
    }
    lines.push("", ...section("Skills", skillLines));

    if (workflows.length > 0) {
      const workflowLines = workflows
        .slice(0, MAX_CARD_WORKFLOWS)
        .map((workflow) =>
          `- ${safeDiscoveryText(workflow.name, 120)}: ${safeDiscoveryText(workflow.description, 240)}`
        );
      if (workflows.length > MAX_CARD_WORKFLOWS) {
        workflowLines.push(`[${workflows.length - MAX_CARD_WORKFLOWS} additional workflows omitted]`);
      }
      lines.push("", ...section("Workflows", workflowLines));
    }

    if (dependencies.length > 0) {
      lines.push("", ...section("Dependencies", bulletLines(boundedItems(dependencies, MAX_CARD_ITEMS))));
    }

    if (ownedPaths.length > 0) {
      lines.push("", ...section("Owned paths", bulletLines(boundedItems(ownedPaths, MAX_CARD_ITEMS))));
    }

    if (manifest.docs !== undefined) {
      lines.push("", ...section("Documentation", [safeDiscoveryText(manifest.docs, 240)]));
    }
  }

  if (plugin.selection_notes.length > 0) {
    lines.push("", ...section("Selection", bulletLines(boundedItems(plugin.selection_notes, MAX_CARD_ITEMS))));
  }

  if (plugin.errors.length > 0) {
    lines.push("", ...section("Diagnostics", bulletLines(boundedItems(plugin.errors, MAX_CARD_ITEMS))));
  }

  return lines.join("\n");
}

function descriptionRows(plugin: DescribedPlugin): Array<[string, string | boolean | readonly string[]]> {
  const manifest = plugin.manifest;
  return [
    ["Name", manifest?.name ?? plugin.directory_name],
    ["Directory name", plugin.directory_name],
    ["Plugin directory", plugin.plugin_directory],
    ["Manifest path", plugin.manifest_path],
    ["Status", plugin.state],
    ["Status source", plugin.status_source],
    ["Effective enabled", plugin.enabled],
    ["Valid", plugin.valid],
    ["Profile", plugin.profile_name],
    ["Profile included", plugin.profile_included],
    ["Configured state", plugin.configured_state],
    ["Configured enabled", plugin.configured_enabled],
    ["Configured disabled", plugin.configured_disabled],
    ["Invocation override", plugin.invocation_override],
    ["Explicitly enabled", plugin.explicitly_enabled],
    ["Explicitly disabled", plugin.explicitly_disabled],
    ["Selection reason", plugin.selection_reason],
    ["Selection notes", plugin.selection_notes],
    ["Package", manifest?.package_name ?? ""],
    ["Version", manifest?.version ?? ""],
    ["Description", manifest?.description ?? ""],
    ["Entrypoint", manifest?.entrypoint ?? ""],
    ["Quality label", manifest?.quality_label ?? ""],
    ["Trust tier", manifest?.trust_tier ?? ""],
    ["Capability modes", manifest?.capability_modes ?? []],
    ["Permission: network", manifest?.permissions.network ?? ""],
    ["Permission: filesystem", manifest?.permissions.filesystem ?? ""],
    ["Permission: sends", manifest?.permissions.sends ?? []],
    ["Permission: persists", manifest?.permissions.persists ?? false],
    ["Permission: external binaries", manifest?.permissions.runs_external_binaries ?? false],
    ["Exposure surfaces", manifest?.exposure.surfaces ?? []],
    ["Exposure default", manifest?.exposure.default_exposure ?? ""],
    ["Hosted exposure default", manifest?.exposure.hosted_default ?? ""],
    ["Skills", manifest?.skills.map((skill) => `${skill.name} [${skill.category}]`) ?? []],
    ["Workflows", (manifest?.workflows ?? []).map((workflow) => workflow.name)],
    ["Dependencies", manifest?.dependencies ?? []],
    ["Owned paths", manifest?.owned_paths ?? []],
    ["Docs", manifest?.docs ?? ""],
    ["Diagnostics", plugin.errors],
  ];
}

function formatTsv(plugin: DescribedPlugin): string {
  return descriptionRows(plugin)
    .map(([key, value]) => `${key}\t${safeDiscoveryText(displayValue(value), 2_000)}`)
    .join("\n");
}

export function formatPluginDescription(
  record: ResolvedWorkspacePluginRecord,
  options: PluginDescribeFormatOptions,
): string {
  const plugin = toDescribedPlugin(record);

  if (options.format === "json") {
    return JSON.stringify(plugin, null, 2);
  }

  if (options.format === "tsv") {
    return formatTsv(plugin);
  }

  return formatCard(plugin);
}
