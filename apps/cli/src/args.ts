import { open, type FileHandle } from "node:fs/promises";
import { TextDecoder } from "node:util";
import { UsageError } from "@security-workbench/core";
import { skillCategoryValues, type SkillCategory } from "@security-workbench/schemas";
import { DEFAULT_PLUGIN_PROFILE_NAME } from "./pluginProfiles.js";

export const CLI_LIST_FORMATS = ["tsv", "table", "json"] as const;
export type CliListFormat = (typeof CLI_LIST_FORMATS)[number];

export const CLI_RUN_FORMATS = ["json", "pretty"] as const;
export type CliRunFormat = (typeof CLI_RUN_FORMATS)[number];

export const CLI_LIST_CATEGORIES = skillCategoryValues;
export type CliListCategory = SkillCategory;

export interface CliSkillsListOptions {
  format: CliListFormat;
  category?: CliListCategory;
}

export interface CliSkillsDescribeOptions {
  format: CliListFormat;
}

export interface CliSkillsRunOptions {
  format: CliRunFormat;
  unsafe?: boolean;
}

export interface CliWorkflowsListOptions {
  format: CliListFormat;
}

export interface CliWorkflowsDescribeOptions {
  format: CliListFormat;
}

export interface CliWorkflowsRunOptions {
  format: CliRunFormat;
  unsafe?: boolean;
}

export interface CliPluginsListOptions {
  format: CliListFormat;
  profile: string;
}

export interface CliPluginsDescribeOptions {
  format: CliListFormat;
  profile: string;
}

export type CliInputSource =
  | { kind: "inline"; value: string }
  | { kind: "file"; path: string };

export type CliCommand =
  | { kind: "help" }
  | { kind: "list" }
  | { kind: "skills_help" }
  | { kind: "skills_list"; options: CliSkillsListOptions }
  | { kind: "skills_describe"; skillName: string; options: CliSkillsDescribeOptions }
  | {
      kind: "skills_run";
      skillName: string;
      input_source: CliInputSource;
      options: CliSkillsRunOptions;
    }
  | { kind: "plugins_help" }
  | { kind: "plugins_list"; options: CliPluginsListOptions }
  | { kind: "plugins_describe"; pluginName: string; options: CliPluginsDescribeOptions }
  | { kind: "workflows_help" }
  | { kind: "workflows_list"; options: CliWorkflowsListOptions }
  | { kind: "workflows_describe"; workflowName: string; options: CliWorkflowsDescribeOptions }
  | {
      kind: "workflows_run";
      workflowName: string;
      input_source: CliInputSource;
      options: CliWorkflowsRunOptions;
    };

const SKILLS_RUN_USAGE =
  "Usage: skills run <skill_name> (--input <value> | --input-file <path>) [--format json|pretty] [--unsafe]";
const SKILLS_LIST_USAGE =
  "Usage: skills list [--category <category>] [--format table|json|tsv]";
const SKILLS_DESCRIBE_USAGE =
  "Usage: skills describe <skill_name> [--format table|json|tsv]";
const PLUGINS_LIST_USAGE =
  "Usage: plugins list [--profile <profile>] [--format table|json|tsv]";
const PLUGINS_DESCRIBE_USAGE =
  "Usage: plugins describe <plugin_name> [--profile <profile>] [--format table|json|tsv]";
const WORKFLOWS_LIST_USAGE =
  "Usage: workflows list [--format table|json|tsv]";
const WORKFLOWS_DESCRIBE_USAGE =
  "Usage: workflows describe <workflow_name> [--format table|json|tsv]";
const WORKFLOWS_RUN_USAGE =
  "Usage: workflows run <workflow_name> (--input <value> | --input-file <path>) [--format json|pretty] [--unsafe]";

function requireFlagValue(argv: string[], index: number, flag: string): string {
  const value = argv[index + 1];

  if (value === undefined) {
    throw new UsageError(`${flag} requires a value`);
  }

  return value;
}

function parseListFormat(value: string): CliListFormat {
  if ((CLI_LIST_FORMATS as readonly string[]).includes(value)) {
    return value as CliListFormat;
  }

  throw new UsageError(
    `Unsupported --format value: ${value}. Supported values: ${CLI_LIST_FORMATS.join(", ")}`
  );
}

function parseRunFormat(value: string): CliRunFormat {
  if ((CLI_RUN_FORMATS as readonly string[]).includes(value)) {
    return value as CliRunFormat;
  }

  throw new UsageError(
    `Unsupported --format value: ${value}. Supported values: ${CLI_RUN_FORMATS.join(", ")}`
  );
}

function parseListCategory(value: string): CliListCategory {
  if ((CLI_LIST_CATEGORIES as readonly string[]).includes(value)) {
    return value as CliListCategory;
  }

  throw new UsageError(
    `Unsupported --category value: ${value}. Supported values: ${CLI_LIST_CATEGORIES.join(", ")}`
  );
}

function parseSkillsListArgs(argv: string[]): CliCommand {
  let format: CliListFormat = "tsv";
  let category: CliListCategory | undefined;
  let seenFormat = false;
  let seenCategory = false;

  for (let index = 2; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token === "--category") {
      if (seenCategory) {
        throw new UsageError("Duplicate --category flag");
      }

      category = parseListCategory(requireFlagValue(argv, index, "--category"));
      seenCategory = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${SKILLS_LIST_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "skills_list", options: { format, category } };
}

function parseSkillsDescribeArgs(argv: string[]): CliCommand {
  const skillName = argv[2];

  if (!skillName || skillName.startsWith("--")) {
    throw new UsageError(SKILLS_DESCRIBE_USAGE);
  }

  let format: CliListFormat = "table";
  let seenFormat = false;

  for (let index = 3; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${SKILLS_DESCRIBE_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "skills_describe", skillName, options: { format } };
}

function parseSkillsRunArgs(argv: string[]): CliCommand {
  const skillName = argv[2];

  if (!skillName) {
    throw new UsageError(SKILLS_RUN_USAGE);
  }

  let inlineInput: string | undefined;
  let inputFile: string | undefined;
  let format: CliRunFormat = "json";
  let seenFormat = false;
  let seenUnsafe = false;

  for (let index = 3; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--input") {
      if (inlineInput !== undefined) {
        throw new UsageError("Duplicate --input flag");
      }

      inlineInput = requireFlagValue(argv, index, "--input");
      index += 1;
      continue;
    }

    if (token === "--input-file") {
      if (inputFile !== undefined) {
        throw new UsageError("Duplicate --input-file flag");
      }

      inputFile = requireFlagValue(argv, index, "--input-file");
      index += 1;
      continue;
    }

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseRunFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token === "--unsafe") {
      if (seenUnsafe) {
        throw new UsageError("Duplicate --unsafe flag");
      }

      seenUnsafe = true;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`Unexpected argument: ${token}`);
  }

  if (inlineInput !== undefined && inputFile !== undefined) {
    throw new UsageError("Use either --input or --input-file, not both");
  }

  if (inlineInput === undefined && inputFile === undefined) {
    throw new UsageError(SKILLS_RUN_USAGE);
  }

  if (seenUnsafe && format !== "pretty") {
    throw new UsageError("--unsafe is only supported with --format pretty");
  }

  return {
    kind: "skills_run",
    skillName,
    input_source:
      inputFile !== undefined
        ? { kind: "file", path: inputFile }
        : { kind: "inline", value: inlineInput as string },
    options: seenUnsafe ? { format, unsafe: true } : { format },
  };
}

function parsePluginsListArgs(argv: string[]): CliCommand {
  let format: CliListFormat = "tsv";
  let profile = DEFAULT_PLUGIN_PROFILE_NAME;
  let seenFormat = false;
  let seenProfile = false;

  for (let index = 2; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--profile") {
      if (seenProfile) {
        throw new UsageError("Duplicate --profile flag");
      }

      profile = requireFlagValue(argv, index, "--profile");
      seenProfile = true;
      index += 1;
      continue;
    }

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${PLUGINS_LIST_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "plugins_list", options: { format, profile } };
}

function parsePluginsDescribeArgs(argv: string[]): CliCommand {
  const pluginName = argv[2];

  if (!pluginName || pluginName.startsWith("--")) {
    throw new UsageError(PLUGINS_DESCRIBE_USAGE);
  }

  let format: CliListFormat = "table";
  let profile = DEFAULT_PLUGIN_PROFILE_NAME;
  let seenFormat = false;
  let seenProfile = false;

  for (let index = 3; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--profile") {
      if (seenProfile) {
        throw new UsageError("Duplicate --profile flag");
      }

      profile = requireFlagValue(argv, index, "--profile");
      seenProfile = true;
      index += 1;
      continue;
    }

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${PLUGINS_DESCRIBE_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "plugins_describe", pluginName, options: { format, profile } };
}

function parseWorkflowsListArgs(argv: string[]): CliCommand {
  let format: CliListFormat = "tsv";
  let seenFormat = false;

  for (let index = 2; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${WORKFLOWS_LIST_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "workflows_list", options: { format } };
}


function parseWorkflowsDescribeArgs(argv: string[]): CliCommand {
  const workflowName = argv[2];

  if (!workflowName || workflowName.startsWith("--")) {
    throw new UsageError(WORKFLOWS_DESCRIBE_USAGE);
  }

  let format: CliListFormat = "table";
  let seenFormat = false;

  for (let index = 3; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseListFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`${WORKFLOWS_DESCRIBE_USAGE}. Unexpected argument: ${token}`);
  }

  return { kind: "workflows_describe", workflowName, options: { format } };
}

function parseWorkflowsRunArgs(argv: string[]): CliCommand {
  const workflowName = argv[2];

  if (!workflowName) {
    throw new UsageError(WORKFLOWS_RUN_USAGE);
  }

  let inlineInput: string | undefined;
  let inputFile: string | undefined;
  let format: CliRunFormat = "json";
  let seenFormat = false;
  let seenUnsafe = false;

  for (let index = 3; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === "--input") {
      if (inlineInput !== undefined) {
        throw new UsageError("Duplicate --input flag");
      }

      inlineInput = requireFlagValue(argv, index, "--input");
      index += 1;
      continue;
    }

    if (token === "--input-file") {
      if (inputFile !== undefined) {
        throw new UsageError("Duplicate --input-file flag");
      }

      inputFile = requireFlagValue(argv, index, "--input-file");
      index += 1;
      continue;
    }

    if (token === "--format") {
      if (seenFormat) {
        throw new UsageError("Duplicate --format flag");
      }

      format = parseRunFormat(requireFlagValue(argv, index, "--format"));
      seenFormat = true;
      index += 1;
      continue;
    }

    if (token === "--unsafe") {
      if (seenUnsafe) {
        throw new UsageError("Duplicate --unsafe flag");
      }

      seenUnsafe = true;
      continue;
    }

    if (token.startsWith("--")) {
      throw new UsageError(`Unknown flag: ${token}`);
    }

    throw new UsageError(`Unexpected argument: ${token}`);
  }

  if (inlineInput !== undefined && inputFile !== undefined) {
    throw new UsageError("Use either --input or --input-file, not both");
  }

  if (inlineInput === undefined && inputFile === undefined) {
    throw new UsageError(WORKFLOWS_RUN_USAGE);
  }

  if (seenUnsafe && format !== "pretty") {
    throw new UsageError("--unsafe is only supported with --format pretty");
  }

  return {
    kind: "workflows_run",
    workflowName,
    input_source:
      inputFile !== undefined
        ? { kind: "file", path: inputFile }
        : { kind: "inline", value: inlineInput as string },
    options: seenUnsafe ? { format, unsafe: true } : { format },
  };
}

function defaultSkillsListCommand(): CliCommand {
  return { kind: "skills_list", options: { format: "tsv", category: undefined } };
}

function defaultPluginsListCommand(): CliCommand {
  return {
    kind: "plugins_list",
    options: { format: "tsv", profile: DEFAULT_PLUGIN_PROFILE_NAME },
  };
}

function defaultWorkflowsListCommand(): CliCommand {
  return { kind: "workflows_list", options: { format: "tsv" } };
}

function parseTopLevelListArgs(argv: string[]): CliCommand {
  const target = argv[1];

  if (target === undefined) {
    return { kind: "list" };
  }

  if (target === "skills") {
    if (argv.length > 2) {
      throw new UsageError("Usage: list skills");
    }

    return defaultSkillsListCommand();
  }

  if (target === "plugins") {
    if (argv.length > 2) {
      throw new UsageError("Usage: list plugins");
    }

    return defaultPluginsListCommand();
  }

  if (target === "workflows") {
    if (argv.length > 2) {
      throw new UsageError("Usage: list workflows");
    }

    return defaultWorkflowsListCommand();
  }

  throw new UsageError(`Unknown list target: ${target}`);
}

export function parseCliArgs(argv: string[]): CliCommand {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    return { kind: "help" };
  }

  const [command, subcommand] = argv;

  if (command === "help") {
    if (argv.length > 1) {
      throw new UsageError("Usage: help");
    }

    return { kind: "help" };
  }

  if (command === "list") {
    return parseTopLevelListArgs(argv);
  }

  if (command === "plugins") {
    if (
      subcommand === undefined ||
      subcommand === "help" ||
      subcommand === "--help" ||
      subcommand === "-h"
    ) {
      if (argv.length > 2) {
        throw new UsageError("Usage: plugins help");
      }

      return { kind: "plugins_help" };
    }

    if (subcommand === "list") {
      return parsePluginsListArgs(argv);
    }

    if (subcommand === "describe") {
      return parsePluginsDescribeArgs(argv);
    }

    throw new UsageError(`Unknown plugins command: ${subcommand ?? ""}`.trim());
  }

  if (command === "workflows") {
    if (
      subcommand === undefined ||
      subcommand === "help" ||
      subcommand === "--help" ||
      subcommand === "-h"
    ) {
      if (argv.length > 2) {
        throw new UsageError("Usage: workflows help");
      }

      return { kind: "workflows_help" };
    }

    if (subcommand === "list") {
      return parseWorkflowsListArgs(argv);
    }

    if (subcommand === "describe") {
      return parseWorkflowsDescribeArgs(argv);
    }

    if (subcommand === "run") {
      return parseWorkflowsRunArgs(argv);
    }

    throw new UsageError(`Unknown workflows command: ${subcommand ?? ""}`.trim());
  }

  if (command !== "skills") {
    throw new UsageError(`Unknown command: ${command}`);
  }

  if (
    subcommand === undefined ||
    subcommand === "help" ||
    subcommand === "--help" ||
    subcommand === "-h"
  ) {
    if (argv.length > 2) {
      throw new UsageError("Usage: skills help");
    }

    return { kind: "skills_help" };
  }

  if (subcommand === "list") {
    return parseSkillsListArgs(argv);
  }

  if (subcommand === "describe") {
    return parseSkillsDescribeArgs(argv);
  }

  if (subcommand === "run") {
    return parseSkillsRunArgs(argv);
  }

  throw new UsageError(`Unknown skills command: ${subcommand ?? ""}`.trim());
}

export async function readBoundedUtf8File(
  filePath: string,
  maxBytes: number
): Promise<string> {
  if (filePath.trim() === "") {
    throw new UsageError("--input-file requires a non-empty path");
  }

  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new UsageError("Input file byte limit must be a positive safe integer");
  }

  let fileHandle: FileHandle;

  try {
    fileHandle = await open(filePath, "r");
  } catch (error) {
    throw new UsageError(
      `Unable to open input file: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  try {
    const fileStat = await fileHandle.stat();

    if (!fileStat.isFile()) {
      throw new UsageError("--input-file must point to a regular file");
    }

    if (fileStat.size > maxBytes) {
      throw new UsageError(
        `Input file exceeds maximum size of ${maxBytes} bytes before read`
      );
    }

    const chunks: Buffer[] = [];
    const scratch = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    let totalBytes = 0;

    while (totalBytes <= maxBytes) {
      const bytesToRead = Math.min(scratch.byteLength, maxBytes + 1 - totalBytes);

      if (bytesToRead <= 0) {
        break;
      }

      const { bytesRead } = await fileHandle.read(scratch, 0, bytesToRead, null);

      if (bytesRead === 0) {
        break;
      }

      totalBytes += bytesRead;
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));

      if (totalBytes > maxBytes) {
        throw new UsageError(
          `Input file exceeds maximum size of ${maxBytes} bytes during read`
        );
      }
    }

    const content = Buffer.concat(chunks, totalBytes);

    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(content);
    } catch {
      throw new UsageError("Input file must be valid UTF-8");
    }
  } catch (error) {
    if (error instanceof UsageError) {
      throw error;
    }

    throw new UsageError(
      `Unable to read input file: ${error instanceof Error ? error.message : String(error)}`
    );
  } finally {
    await fileHandle.close();
  }
}
