#!/usr/bin/env node

import {
  discoverWorkspacePlugins,
  errorMessage,
  isSecurityWorkbenchError,
  resolvePluginProfile,
  SkillRegistry,
  SkillRunner,
  WorkflowRegistry,
  WorkflowRunner,
  type ProfiledWorkspacePluginDiscoveryRecord,
} from "@security-workbench/core";
import { skills as outputSkills } from "@security-workbench/core-output";
import { skills as parserSkills } from "@security-workbench/core-parsers";
import { skills as reviewerSkills } from "@security-workbench/core-reviewers";
import { skills as scoringSkills } from "@security-workbench/core-scoring";
import { skills as utilitySkills } from "@security-workbench/core-utilities";
import { skills as macOuiSkills } from "@security-workbench/plugin-mac-oui";
import { skills as networkRegistrySkills } from "@security-workbench/plugin-network-registries";
import {
  skillCategoryValues,
  type Skill,
  type WorkflowDefinition,
} from "@security-workbench/schemas";
import { parseCliArgs, readBoundedUtf8File } from "./args.js";
import { formatSkillDescription } from "./describeFormat.js";
import { formatSkillList } from "./listFormat.js";
import { formatPluginDescription } from "./pluginDescribeFormat.js";
import { formatPluginList } from "./pluginListFormat.js";
import { resolvePluginWorkspaceRoot } from "./pluginWorkspaceRoot.js";
import { officialPluginProfiles } from "./pluginProfiles.js";
import { formatSkillRunResult } from "./runFormat.js";
import { workflows } from "./workflows.js";
import { formatWorkflowDescription } from "./workflowDescribeFormat.js";
import { formatWorkflowList } from "./workflowListFormat.js";
import { formatWorkflowRunResult } from "./workflowRunFormat.js";

const DEFAULT_MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024;

function topLevelHelp(): string {
  return [
    "Security Workbench",
    "",
    "Usage:",
    "  security-workbench help",
    "  security-workbench list",
    "  security-workbench skills <command>",
    "  security-workbench workflows <command>",
    "  security-workbench plugins <command>",
    "",
    "Commands:",
    "  list        Show workflows and skill categories",
    "  skills      Run or inspect skills",
    "  workflows   Run or inspect workflows",
    "  plugins     Inspect workspace plugins",
    "",
    "Use:",
    "  security-workbench skills help",
    "  security-workbench workflows help",
    "  security-workbench plugins help",
  ].join("\n");
}

function skillsHelp(): string {
  return [
    "Security Workbench skills",
    "",
    "Usage:",
    "  security-workbench skills list",
    "  security-workbench skills describe <skill>",
    "  security-workbench skills run <skill> --input <text>",
    "  security-workbench skills run <skill> --input-file <path>",
  ].join("\n");
}

function pluginsHelp(): string {
  return [
    "Security Workbench plugins",
    "",
    "Usage:",
    "  security-workbench plugins list [--profile <profile>]",
    "  security-workbench plugins describe <plugin> [--profile <profile>]",
  ].join("\n");
}

function workflowsHelp(): string {
  return [
    "Security Workbench workflows",
    "",
    "Usage:",
    "  security-workbench workflows list",
    "  security-workbench workflows describe <workflow>",
    "  security-workbench workflows run <workflow> --input-file <path>",
  ].join("\n");
}

function discoverySummary(
  skills: readonly Skill<unknown, unknown>[],
  workflowDefinitions: readonly WorkflowDefinition[]
): string {
  const observedCategories = new Set(
    skills.map((skill) => skill.metadata.category)
  );
  const categories = skillCategoryValues.filter((category) =>
    observedCategories.has(category)
  );

  return [
    "Security Workbench",
    "",
    "Workflows:",
    ...workflowDefinitions.map((workflow) => `  ${workflow.name}`),
    "",
    "Skill categories:",
    ...categories.map((category) => `  ${category}`),
    "",
    "Use:",
    "  security-workbench skills list",
    "  security-workbench workflows list",
    "  security-workbench plugins list",
  ].join("\n");
}

function resolvePluginRecord(
  records: readonly ProfiledWorkspacePluginDiscoveryRecord[],
  pluginName: string,
): ProfiledWorkspacePluginDiscoveryRecord {
  const directoryMatch = records.find((record) => record.directory_name === pluginName);
  if (directoryMatch !== undefined) {
    return directoryMatch;
  }

  const manifestMatches = records.filter((record) => record.manifest?.name === pluginName);

  if (manifestMatches.length > 1) {
    throw new Error(`Plugin name is ambiguous: ${pluginName}`);
  }

  if (manifestMatches.length === 1) {
    return manifestMatches[0] as ProfiledWorkspacePluginDiscoveryRecord;
  }

  throw new Error(`Unknown plugin: ${pluginName}`);
}

function buildSkillRegistry(): SkillRegistry {
  const registry = new SkillRegistry();

  for (const skill of utilitySkills) {
    registry.register(skill);
  }

  for (const skill of parserSkills) {
    registry.register(skill);
  }

  for (const skill of networkRegistrySkills) {
    registry.register(skill);
  }

  for (const skill of macOuiSkills) {
    registry.register(skill);
  }

  for (const skill of reviewerSkills) {
    registry.register(skill);
  }

  for (const skill of scoringSkills) {
    registry.register(skill);
  }

  for (const skill of outputSkills) {
    registry.register(skill);
  }

  return registry;
}

function buildWorkflowRegistry(skillRegistry: SkillRegistry): WorkflowRegistry {
  const registry = new WorkflowRegistry();
  const knownSkillNames = skillRegistry.list().map((skill) => skill.metadata.name);

  for (const workflow of workflows) {
    registry.register(workflow, { knownSkillNames });
  }

  return registry;
}

async function resolveInput(command: ReturnType<typeof parseCliArgs>): Promise<string> {
  if (command.kind !== "skills_run" && command.kind !== "workflows_run") {
    throw new Error("resolveInput only supports run commands");
  }

  if (command.input_source.kind === "inline") {
    return command.input_source.value;
  }

  return await readBoundedUtf8File(
    command.input_source.path,
    DEFAULT_MAX_INPUT_FILE_BYTES
  );
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  try {
    const command = parseCliArgs(argv);

    if (command.kind === "help") {
      console.log(topLevelHelp());
      return 0;
    }

    if (command.kind === "skills_help") {
      console.log(skillsHelp());
      return 0;
    }

    if (command.kind === "plugins_help") {
      console.log(pluginsHelp());
      return 0;
    }

    if (command.kind === "workflows_help") {
      console.log(workflowsHelp());
      return 0;
    }

    if (command.kind === "plugins_list" || command.kind === "plugins_describe") {
      const workspaceRoot = await resolvePluginWorkspaceRoot();
      const discoveredPlugins = await discoverWorkspacePlugins(workspaceRoot);
      const profile = resolvePluginProfile(
        discoveredPlugins,
        officialPluginProfiles,
        command.options.profile,
      );

      if (command.kind === "plugins_list") {
        const output = formatPluginList(profile.plugins, command.options);
        if (output.length > 0) {
          console.log(output);
        }
        return 0;
      }

      const plugin = resolvePluginRecord(profile.plugins, command.pluginName);
      const output = formatPluginDescription(plugin, command.options);
      if (output.length > 0) {
        console.log(output);
      }
      return 0;
    }

    const skillRegistry = buildSkillRegistry();
    const workflowRegistry = buildWorkflowRegistry(skillRegistry);

    if (command.kind === "list") {
      console.log(discoverySummary(skillRegistry.list(), workflowRegistry.list()));
      return 0;
    }

    if (command.kind === "skills_list") {
      const output = formatSkillList(skillRegistry.list(), command.options);

      if (output.length > 0) {
        console.log(output);
      }

      return 0;
    }

    if (command.kind === "skills_describe") {
      const skill = skillRegistry.get(command.skillName);
      const output = formatSkillDescription(skill, command.options);

      if (output.length > 0) {
        console.log(output);
      }

      return 0;
    }

    if (command.kind === "workflows_list") {
      const output = formatWorkflowList(workflowRegistry.list(), command.options);

      if (output.length > 0) {
        console.log(output);
      }

      return 0;
    }

    if (command.kind === "workflows_describe") {
      const workflow = workflowRegistry.get(command.workflowName);
      const output = formatWorkflowDescription(workflow, command.options);

      if (output.length > 0) {
        console.log(output);
      }

      return 0;
    }

    const input = await resolveInput(command);

    if (command.kind === "workflows_run") {
      const runner = new WorkflowRunner(workflowRegistry, skillRegistry);
      const result = await runner.run(command.workflowName, input);

      console.log(formatWorkflowRunResult(result, command.options));

      if (result.status === "completed") {
        return 0;
      }

      if (result.status === "refused") {
        return 3;
      }

      return 1;
    }

    const runner = new SkillRunner(skillRegistry);
    const result = await runner.run(command.skillName, input);

    console.log(formatSkillRunResult(result, command.options));

    if (result.status === "completed") {
      return 0;
    }

    if (result.status === "refused") {
      return 3;
    }

    return 1;
  } catch (error) {
    console.error(errorMessage(error));
    return isSecurityWorkbenchError(error) ? 2 : 1;
  }
}

main().then((exitCode) => {
  process.exitCode = exitCode;
});
