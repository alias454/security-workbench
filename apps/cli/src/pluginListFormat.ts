import type { ProfiledWorkspacePluginDiscoveryRecord } from "@security-workbench/core";
import type { CliListFormat } from "./args.js";
import { safeDiscoveryText, truncateForTable } from "./discoveryFormat.js";

export interface PluginListFormatOptions {
  format: CliListFormat;
}

interface ListedPlugin {
  directory_name: string;
  name: string;
  package_name?: string;
  version?: string;
  valid: boolean;
  profile_name: string;
  profile_included: boolean;
  trust_tier?: string;
  quality_label?: string;
  skill_count: number;
  workflow_count: number;
  description?: string;
  summary: string;
  errors: readonly string[];
}

function pluginName(record: ProfiledWorkspacePluginDiscoveryRecord): string {
  return record.manifest?.name ?? record.directory_name;
}

function pluginSummary(record: ProfiledWorkspacePluginDiscoveryRecord): string {
  if (!record.valid) {
    const firstError = record.errors[0] ?? "Plugin discovery validation failed.";
    return safeDiscoveryText(`Invalid: ${firstError}`, 160);
  }

  return safeDiscoveryText(record.manifest?.description ?? "Plugin manifest is unavailable.", 160);
}

function toListedPlugin(record: ProfiledWorkspacePluginDiscoveryRecord): ListedPlugin {
  return {
    directory_name: record.directory_name,
    name: pluginName(record),
    ...(record.manifest?.package_name === undefined
      ? {}
      : { package_name: record.manifest.package_name }),
    ...(record.manifest?.version === undefined ? {} : { version: record.manifest.version }),
    valid: record.valid,
    profile_name: record.profile_name,
    profile_included: record.profile_included,
    ...(record.manifest?.trust_tier === undefined
      ? {}
      : { trust_tier: record.manifest.trust_tier }),
    ...(record.manifest?.quality_label === undefined
      ? {}
      : { quality_label: record.manifest.quality_label }),
    skill_count: record.manifest?.skills.length ?? 0,
    workflow_count: record.manifest?.workflows?.length ?? 0,
    ...(record.manifest?.description === undefined
      ? {}
      : { description: record.manifest.description }),
    summary: pluginSummary(record),
    errors: [...record.errors],
  };
}

function pad(value: string, width: number): string {
  return value.padEnd(width, " ");
}

function formatTable(plugins: readonly ListedPlugin[]): string {
  if (plugins.length === 0) {
    return "";
  }

  const headers = ["Plugin", "Version", "Status", "Quality", "Profile", "Included", "Trust", "Skills", "Workflows", "Summary"] as const;
  const rows = plugins.map((plugin) => [
    safeDiscoveryText(plugin.name, 120),
    safeDiscoveryText(plugin.version ?? "-", 40),
    plugin.valid ? "valid" : "invalid",
    safeDiscoveryText(plugin.quality_label ?? "-", 40),
    safeDiscoveryText(plugin.profile_name, 40),
    plugin.profile_included ? "yes" : "no",
    safeDiscoveryText(plugin.trust_tier ?? "-", 40),
    String(plugin.skill_count),
    String(plugin.workflow_count),
    truncateForTable(plugin.summary),
  ] as const);

  const widths = headers.map((header, index) =>
    Math.max(header.length, ...rows.map((row) => row[index].length))
  );

  return [
    headers.map((header, index) => pad(header, widths[index])).join("  "),
    headers.map((header, index) => pad("-".repeat(header.length), widths[index])).join("  "),
    ...rows.map((row) => row.map((value, index) => pad(value, widths[index])).join("  ")),
  ].join("\n");
}

export function formatPluginList(
  records: readonly ProfiledWorkspacePluginDiscoveryRecord[],
  options: PluginListFormatOptions,
): string {
  const plugins = records.map(toListedPlugin);

  if (options.format === "json") {
    return JSON.stringify(plugins, null, 2);
  }

  if (options.format === "table") {
    return formatTable(plugins);
  }

  return plugins
    .map((plugin) => `${safeDiscoveryText(plugin.name, 120)}\t${plugin.summary}`)
    .join("\n");
}
