import { skills as outputSkills } from "@security-workbench/core-output";
import { skills as parserSkills } from "@security-workbench/core-parsers";
import { skills as reviewerSkills } from "@security-workbench/core-reviewers";
import { skills as utilitySkills } from "@security-workbench/core-utilities";
import {
  skills as browserExtensionSkills,
  workflows as browserExtensionWorkflows,
} from "@security-workbench/plugin-browser-extension";
import {
  skills as certificateSkills,
  workflows as certificateWorkflows,
} from "@security-workbench/plugin-certificates";
import { skills as emailSkills } from "@security-workbench/plugin-email";
import { skills as macOuiSkills } from "@security-workbench/plugin-mac-oui";
import { skills as networkRegistrySkills } from "@security-workbench/plugin-network-registries";
import {
  skills as packageSkills,
  workflows as packageWorkflows,
} from "@security-workbench/plugin-packages";
import {
  skills as scannerNormalizeSkills,
  workflows as scannerNormalizeWorkflows,
} from "@security-workbench/plugin-scanner-normalize";
import {
  skills as sbomSkills,
  workflows as sbomWorkflows,
} from "@security-workbench/plugin-sbom";
import { skills as urlTriageSkills } from "@security-workbench/plugin-url-triage";
import type {
  PluginProfileDefinition,
  Skill,
  WorkflowDefinition,
} from "@security-workbench/schemas";

export const DEFAULT_PLUGIN_PROFILE_NAME = "default";

export interface OfficialPluginRuntime {
  readonly name: string;
  readonly skills: readonly Skill<unknown, unknown>[];
  readonly workflows?: readonly WorkflowDefinition[];
}

export const officialPluginRuntimes: readonly OfficialPluginRuntime[] = [
  { name: "core-utilities", skills: utilitySkills },
  { name: "core-parsers", skills: parserSkills },
  {
    name: "plugin-scanner-normalize",
    skills: scannerNormalizeSkills,
    workflows: scannerNormalizeWorkflows,
  },
  {
    name: "plugin-browser-extension",
    skills: browserExtensionSkills,
    workflows: browserExtensionWorkflows,
  },
  {
    name: "plugin-certificates",
    skills: certificateSkills,
    workflows: certificateWorkflows,
  },
  { name: "plugin-network-registries", skills: networkRegistrySkills },
  { name: "plugin-mac-oui", skills: macOuiSkills },
  {
    name: "plugin-packages",
    skills: packageSkills,
    workflows: packageWorkflows,
  },
  { name: "plugin-sbom", skills: sbomSkills, workflows: sbomWorkflows },
  { name: "plugin-url-triage", skills: urlTriageSkills },
  { name: "plugin-email", skills: emailSkills },
  { name: "core-reviewers", skills: reviewerSkills },
  { name: "core-output", skills: outputSkills },
];

export const officialPluginProfiles = [
  {
    name: DEFAULT_PLUGIN_PROFILE_NAME,
    description: "Enable every valid official first-party workspace plugin.",
    plugins: officialPluginRuntimes.map((plugin) => plugin.name),
  },
  {
    name: "minimal",
    description: "Enable core local transforms, parsers, and output helpers only.",
    plugins: ["core-output", "core-parsers", "core-utilities"],
  },
] as const satisfies readonly PluginProfileDefinition[];
