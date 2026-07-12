#!/usr/bin/env node

import {
  discoverWorkspacePlugins,
  errorMessage,
  isSecurityWorkbenchError,
  resolveLocalPluginSelection,
  resolvePluginProfile,
  SkillRegistry,
  SkillRunner,
  ValidationError,
  WorkflowRegistry,
  WorkflowRunner,
  type ResolvedWorkspacePluginRecord,
  type WorkspacePluginDiscoveryRecord,
} from "@security-workbench/core";
import {
  skillCategoryValues,
  type Skill,
  type WorkflowDefinition,
} from "@security-workbench/schemas";
import {
  parseCliArgs,
  readBoundedUtf8File,
  type CliPluginControlOptions,
} from "./args.js";
import { formatSkillDescription } from "./describeFormat.js";
import { formatSkillList } from "./listFormat.js";
import { formatPluginDescription } from "./pluginDescribeFormat.js";
import { formatPluginList } from "./pluginListFormat.js";
import {
  readLocalPluginConfiguration,
  resetAllPersistedPluginStates,
  resetPersistedPluginState,
  resolveLocalPluginConfigPath,
  setPersistedPluginState,
} from "./pluginConfig.js";
import { resolvePluginWorkspaceRoot } from "./pluginWorkspaceRoot.js";
import {
  DEFAULT_PLUGIN_PROFILE_NAME,
  officialPluginProfiles,
  officialPluginRuntimes,
} from "./pluginProfiles.js";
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
    "  plugins     Inspect and configure workspace plugins",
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
    "  security-workbench skills list [plugin controls]",
    "  security-workbench skills describe <skill> [plugin controls]",
    "  security-workbench skills run <skill> --input <text> [plugin controls]",
    "  security-workbench skills run <skill> --input-file <path> [plugin controls]",
    "",
    "Plugin controls:",
    "  --profile <profile>",
    "  --enable-plugin <plugin>",
    "  --disable-plugin <plugin>",
  ].join("\n");
}

function pluginsHelp(): string {
  return [
    "Security Workbench plugins",
    "",
    "Usage:",
    "  security-workbench plugins list [plugin controls]",
    "  security-workbench plugins describe <plugin> [plugin controls]",
    "  security-workbench plugins enable <plugin>",
    "  security-workbench plugins disable <plugin>",
    "  security-workbench plugins reset <plugin>",
    "  security-workbench plugins reset --all",
    "",
    "Plugin controls:",
    "  --profile <profile>",
    "  --enable-plugin <plugin>",
    "  --disable-plugin <plugin>",
  ].join("\n");
}

function workflowsHelp(): string {
  return [
    "Security Workbench workflows",
    "",
    "Usage:",
    "  security-workbench workflows list [plugin controls]",
    "  security-workbench workflows describe <workflow> [plugin controls]",
    "  security-workbench workflows run <workflow> --input-file <path> [plugin controls]",
    "",
    "Plugin controls:",
    "  --profile <profile>",
    "  --enable-plugin <plugin>",
    "  --disable-plugin <plugin>",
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

function resolvePluginRecord<T extends WorkspacePluginDiscoveryRecord>(
  records: readonly T[],
  pluginName: string,
): T {
  const directoryMatch = records.find((record) => record.directory_name === pluginName);
  if (directoryMatch !== undefined) {
    return directoryMatch;
  }

  const manifestMatches = records.filter((record) => record.manifest?.name === pluginName);

  if (manifestMatches.length > 1) {
    throw new ValidationError(`Plugin name is ambiguous: ${pluginName}`);
  }

  if (manifestMatches.length === 1) {
    return manifestMatches[0] as T;
  }

  throw new ValidationError(`Unknown plugin: ${pluginName}`);
}

function pluginIdentity(record: WorkspacePluginDiscoveryRecord): string {
  return record.manifest?.name ?? record.directory_name;
}

function assertRuntimeManifestAlignment(
  record: ResolvedWorkspacePluginRecord,
  runtimeSkillNames: readonly string[],
  runtimeWorkflowNames: readonly string[],
): void {
  if (record.manifest === undefined) {
    throw new ValidationError(`Enabled plugin has no valid manifest: ${pluginIdentity(record)}`);
  }

  const declared = record.manifest.skills.map((skill) => skill.name).sort();
  const runtime = [...runtimeSkillNames].sort();
  if (declared.length !== runtime.length || declared.some((name, index) => name !== runtime[index])) {
    throw new ValidationError(
      `Plugin manifest/runtime skill mismatch for ${record.manifest.name}.`,
    );
  }

  const declaredWorkflows = (record.manifest.workflows ?? []).map((workflow) => workflow.name).sort();
  const runtimeWorkflows = [...runtimeWorkflowNames].sort();
  if (
    declaredWorkflows.length !== runtimeWorkflows.length ||
    declaredWorkflows.some((name, index) => name !== runtimeWorkflows[index])
  ) {
    throw new ValidationError(
      `Plugin manifest/runtime workflow mismatch for ${record.manifest.name}.`,
    );
  }
}

function assertStaticallyRegistrable(
  pluginNames: readonly string[],
  label: string,
): void {
  const runtimeNames = new Set<string>(officialPluginRuntimes.map((plugin) => plugin.name));
  for (const pluginName of pluginNames) {
    if (!runtimeNames.has(pluginName)) {
      throw new ValidationError(
        `${label} plugin is not available for static local registration: ${pluginName}`,
      );
    }
  }
}

async function discoverPlugins(): Promise<readonly WorkspacePluginDiscoveryRecord[]> {
  const workspaceRoot = await resolvePluginWorkspaceRoot();
  return await discoverWorkspacePlugins(workspaceRoot);
}

async function resolvePluginSelection(
  options: CliPluginControlOptions,
): Promise<readonly ResolvedWorkspacePluginRecord[]> {
  assertStaticallyRegistrable(options.enablePlugins, "Invocation-enabled");

  const discoveredPlugins = await discoverPlugins();
  const configPath = resolveLocalPluginConfigPath();
  const localConfig = await readLocalPluginConfiguration(configPath);
  assertStaticallyRegistrable(localConfig.plugins.enabled, "Persistently enabled");

  const profile = resolvePluginProfile(
    discoveredPlugins,
    officialPluginProfiles,
    options.profile,
  );

  return resolveLocalPluginSelection(profile.plugins, {
    configured_enable_plugins: localConfig.plugins.enabled,
    configured_disable_plugins: localConfig.plugins.disabled,
    enable_plugins: options.enablePlugins,
    disable_plugins: options.disablePlugins,
  });
}

async function updatePersistedPluginState(
  pluginName: string,
  state: "enabled" | "disabled",
): Promise<string> {
  const discoveredPlugins = await discoverPlugins();
  let record: WorkspacePluginDiscoveryRecord;
  try {
    record = resolvePluginRecord(discoveredPlugins, pluginName);
  } catch (error) {
    if (error instanceof ValidationError && error.message.startsWith("Unknown plugin:")) {
      throw new ValidationError(
        `Unknown plugin: ${pluginName}. Install and discover the plugin before changing its state.`,
      );
    }
    throw error;
  }

  if (!record.valid || record.manifest === undefined) {
    throw new ValidationError(
      `Plugin cannot be ${state} because its manifest is invalid: ${pluginName}`,
    );
  }

  const canonicalName = record.manifest.name;
  if (state === "enabled") {
    assertStaticallyRegistrable([canonicalName], "Persistently enabled");
  }

  const configPath = resolveLocalPluginConfigPath();
  await setPersistedPluginState(configPath, canonicalName, state);
  return [
    `Plugin ${canonicalName} is persistently ${state}.`,
    `Configuration: ${configPath}`,
  ].join("\n");
}

async function resetPersistedPluginOverride(pluginName: string): Promise<string> {
  const configPath = resolveLocalPluginConfigPath();
  const localConfig = await readLocalPluginConfiguration(configPath);
  const configuredNames = new Set([
    ...localConfig.plugins.enabled,
    ...localConfig.plugins.disabled,
  ]);
  const discoveredPlugins = await discoverPlugins();

  let canonicalName: string;
  try {
    const record = resolvePluginRecord(discoveredPlugins, pluginName);
    canonicalName = record.manifest?.name ?? record.directory_name;
  } catch (error) {
    if (
      error instanceof ValidationError &&
      error.message.startsWith("Unknown plugin:") &&
      configuredNames.has(pluginName)
    ) {
      canonicalName = pluginName;
    } else if (error instanceof ValidationError && error.message.startsWith("Unknown plugin:")) {
      throw new ValidationError(
        `Unknown plugin: ${pluginName}. Install and discover the plugin before changing its state.`,
      );
    } else {
      throw error;
    }
  }

  await resetPersistedPluginState(configPath, canonicalName);
  return [
    `Plugin ${canonicalName} now follows profile selection.`,
    `Configuration: ${configPath}`,
  ].join("\n");
}

async function resetAllPersistedPluginOverrides(): Promise<string> {
  const configPath = resolveLocalPluginConfigPath();
  await resetAllPersistedPluginStates(configPath);
  return [
    "All persisted plugin overrides were reset.",
    `Configuration: ${configPath}`,
  ].join("\n");
}

function buildSkillRegistry(
  plugins: readonly ResolvedWorkspacePluginRecord[],
): SkillRegistry {
  const registry = new SkillRegistry();

  for (const runtime of officialPluginRuntimes) {
    const matches = plugins.filter((plugin) => pluginIdentity(plugin) === runtime.name);
    if (matches.length !== 1) {
      throw new ValidationError(`Expected one workspace plugin record for ${runtime.name}.`);
    }

    const plugin = matches[0] as ResolvedWorkspacePluginRecord;
    if (!plugin.enabled) {
      continue;
    }

    assertRuntimeManifestAlignment(
      plugin,
      runtime.skills.map((skill) => skill.metadata.name),
      (runtime.workflows ?? []).map((workflow) => workflow.name),
    );

    for (const skill of runtime.skills) {
      registry.register(skill);
    }
  }

  return registry;
}

function buildWorkflowRegistry(
  skillRegistry: SkillRegistry,
  plugins: readonly ResolvedWorkspacePluginRecord[],
): WorkflowRegistry {
  const registry = new WorkflowRegistry();
  const knownSkillNames = skillRegistry.list().map((skill) => skill.metadata.name);
  const knownSkillSet = new Set(knownSkillNames);

  const enabledPluginNames = new Set(
    plugins
      .filter((plugin) => plugin.enabled)
      .map((plugin) => pluginIdentity(plugin)),
  );
  const workflowDefinitions = [
    ...workflows,
    ...officialPluginRuntimes
      .filter((runtime) => enabledPluginNames.has(runtime.name))
      .flatMap((runtime) => runtime.workflows ?? []),
  ];

  for (const workflow of workflowDefinitions) {
    if (!workflow.steps.every((step) => knownSkillSet.has(step.skill))) {
      continue;
    }
    registry.register(workflow, { knownSkillNames });
  }

  return registry;
}

function defaultPluginControls(): CliPluginControlOptions {
  return {
    profile: DEFAULT_PLUGIN_PROFILE_NAME,
    enablePlugins: [],
    disablePlugins: [],
  };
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

    if (command.kind === "plugins_enable" || command.kind === "plugins_disable") {
      const state = command.kind === "plugins_enable" ? "enabled" : "disabled";
      console.log(await updatePersistedPluginState(command.pluginName, state));
      return 0;
    }

    if (command.kind === "plugins_reset") {
      console.log(await resetPersistedPluginOverride(command.pluginName));
      return 0;
    }

    if (command.kind === "plugins_reset_all") {
      console.log(await resetAllPersistedPluginOverrides());
      return 0;
    }

    const controls = command.kind === "list"
      ? defaultPluginControls()
      : command.options;
    const plugins = await resolvePluginSelection(controls);

    if (command.kind === "plugins_list") {
      const output = formatPluginList(plugins, command.options);
      if (output.length > 0) {
        console.log(output);
      }
      return 0;
    }

    if (command.kind === "plugins_describe") {
      const plugin = resolvePluginRecord(plugins, command.pluginName);
      const output = formatPluginDescription(plugin, command.options);
      if (output.length > 0) {
        console.log(output);
      }
      return 0;
    }

    const skillRegistry = buildSkillRegistry(plugins);
    const workflowRegistry = buildWorkflowRegistry(skillRegistry, plugins);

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
