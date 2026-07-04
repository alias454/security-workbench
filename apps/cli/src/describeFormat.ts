import type { Skill } from "@security-workbench/schemas";
import type { CliListFormat } from "./args.js";
import { bulletLines, resolveSkillDiscovery, section } from "./discoveryFormat.js";

export interface SkillDescribeFormatOptions {
  format: CliListFormat;
}

interface DescribedSkill {
  name: string;
  version: string;
  category: string;
  description: string;
  summary: string;
  about: string;
  use_cases: readonly string[];
  limits: readonly string[];
  execution: {
    mode: string;
    network_access: string;
    deterministic: boolean;
  };
  permissions: {
    network: string;
    filesystem: string;
    sends: string[];
    persists: boolean;
    runs_external_binaries: boolean;
  };
}

function toDescribedSkill(skill: Skill<unknown, unknown>): DescribedSkill {
  const discovery = resolveSkillDiscovery(skill.metadata);

  return {
    name: skill.metadata.name,
    version: skill.metadata.version,
    category: skill.metadata.category,
    description: skill.metadata.description,
    summary: discovery.summary,
    about: discovery.about,
    use_cases: discovery.use_cases,
    limits: discovery.limits,
    execution: {
      mode: skill.metadata.execution.mode,
      network_access: skill.metadata.execution.network_access,
      deterministic: skill.metadata.execution.deterministic,
    },
    permissions: {
      network: skill.metadata.permissions?.network ?? "none",
      filesystem: skill.metadata.permissions?.filesystem ?? "none",
      sends: [...(skill.metadata.permissions?.sends ?? [])],
      persists: skill.metadata.permissions?.persists ?? false,
      runs_external_binaries: skill.metadata.permissions?.runs_external_binaries ?? false,
    },
  };
}

function displayValue(value: string | boolean | readonly string[]): string {
  if (Array.isArray(value)) {
    return value.length === 0 ? "[]" : value.join(", ");
  }

  return String(value);
}

function descriptionRows(skill: DescribedSkill): Array<[string, string | boolean | readonly string[]]> {
  return [
    ["Name", skill.name],
    ["Version", skill.version],
    ["Category", skill.category],
    ["Summary", skill.summary],
    ["About", skill.about],
    ["Use when", skill.use_cases],
    ["Limits", skill.limits],
    ["Execution mode", skill.execution.mode],
    ["Network access", skill.execution.network_access],
    ["Deterministic", skill.execution.deterministic],
    ["Permission: network", skill.permissions.network],
    ["Permission: filesystem", skill.permissions.filesystem],
    ["Permission: sends", skill.permissions.sends],
    ["Permission: persists", skill.permissions.persists],
    ["Permission: external binaries", skill.permissions.runs_external_binaries],
  ];
}

function formatCard(skill: DescribedSkill): string {
  const lines = [
    skill.name,
    "-".repeat(skill.name.length),
    "",
    `Version: ${skill.version}`,
    `Category: ${skill.category}`,
    `Execution: ${skill.execution.mode}`,
    `Network: ${skill.execution.network_access}`,
    `Deterministic: ${skill.execution.deterministic}`,
    `Filesystem: ${skill.permissions.filesystem}`,
    `External binaries: ${skill.permissions.runs_external_binaries}`,
    "",
    ...section("Summary", [skill.summary]),
    "",
    ...section("About", [skill.about]),
  ];

  if (skill.use_cases.length > 0) {
    lines.push("", ...section("Use when", bulletLines(skill.use_cases)));
  }

  if (skill.limits.length > 0) {
    lines.push("", ...section("Limits", bulletLines(skill.limits)));
  }

  if (skill.permissions.sends.length > 0 || skill.permissions.persists || skill.permissions.network !== "none") {
    lines.push("", ...section("Permissions", [
      `Network permission: ${skill.permissions.network}`,
      `Sends: ${displayValue(skill.permissions.sends)}`,
      `Persists: ${skill.permissions.persists}`,
    ]));
  }

  return lines.join("\n");
}

function formatTsv(skill: DescribedSkill): string {
  return descriptionRows(skill)
    .map(([key, value]) => `${key}\t${displayValue(value)}`)
    .join("\n");
}

function formatJson(skill: DescribedSkill): string {
  return JSON.stringify(skill, null, 2);
}

export function formatSkillDescription(
  skill: Skill<unknown, unknown>,
  options: SkillDescribeFormatOptions
): string {
  const described = toDescribedSkill(skill);

  if (options.format === "json") {
    return formatJson(described);
  }

  if (options.format === "tsv") {
    return formatTsv(described);
  }

  return formatCard(described);
}
