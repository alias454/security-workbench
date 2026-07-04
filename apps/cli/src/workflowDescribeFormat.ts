import type { WorkflowDefinition } from "@security-workbench/schemas";
import type { CliListFormat } from "./args.js";
import { bulletLines, resolveWorkflowDiscovery, section } from "./discoveryFormat.js";

export interface WorkflowDescribeFormatOptions {
  format: CliListFormat;
}

interface DescribedWorkflow {
  name: string;
  version: string;
  description: string;
  summary: string;
  about: string;
  use_cases: readonly string[];
  inputs: readonly string[];
  output?: string;
  limits: readonly string[];
  steps: readonly {
    id: string;
    skill: string;
    input_from?: string;
  }[];
}

function toDescribedWorkflow(workflow: WorkflowDefinition): DescribedWorkflow {
  const discovery = resolveWorkflowDiscovery(workflow);

  return {
    name: workflow.name,
    version: workflow.version,
    description: workflow.description,
    summary: discovery.summary,
    about: discovery.about,
    use_cases: discovery.use_cases,
    inputs: discovery.inputs,
    output: discovery.output,
    limits: discovery.limits,
    steps: workflow.steps.map((step) => ({
      id: step.id,
      skill: step.skill,
      ...(step.input_from !== undefined ? { input_from: step.input_from } : {}),
    })),
  };
}

function displayValue(value: string | readonly string[]): string {
  if (typeof value === "string") {
    return value;
  }

  return value.length === 0 ? "[]" : value.join(", ");
}

function descriptionRows(workflow: DescribedWorkflow): Array<[string, string | readonly string[]]> {
  return [
    ["Name", workflow.name],
    ["Version", workflow.version],
    ["Summary", workflow.summary],
    ["About", workflow.about],
    ["Use when", workflow.use_cases],
    ["Inputs", workflow.inputs],
    ["Output", workflow.output ?? ""],
    ["Limits", workflow.limits],
    ["Step count", String(workflow.steps.length)],
    ["Steps", workflow.steps.map((step) => `${step.id}: ${step.skill}`)],
  ];
}

function formatCard(workflow: DescribedWorkflow): string {
  const lines = [
    workflow.name,
    "-".repeat(workflow.name.length),
    "",
    `Version: ${workflow.version}`,
    `Steps: ${workflow.steps.length}`,
    "Network: none",
    "",
    ...section("Summary", [workflow.summary]),
    "",
    ...section("About", [workflow.about]),
  ];

  if (workflow.use_cases.length > 0) {
    lines.push("", ...section("Use when", bulletLines(workflow.use_cases)));
  }

  if (workflow.inputs.length > 0) {
    lines.push("", ...section("Input", bulletLines(workflow.inputs)));
  }

  if (workflow.output) {
    lines.push("", ...section("Output", [workflow.output]));
  }

  lines.push("", ...section("Steps", workflow.steps.map((step) => {
    const source = step.input_from ? ` from ${step.input_from}` : " from initial input";
    return `- ${step.id}: ${step.skill}${source}`;
  })));

  if (workflow.limits.length > 0) {
    lines.push("", ...section("Limits", bulletLines(workflow.limits)));
  }

  return lines.join("\n");
}

function formatTsv(workflow: DescribedWorkflow): string {
  return descriptionRows(workflow)
    .map(([key, value]) => `${key}\t${displayValue(value)}`)
    .join("\n");
}

function formatJson(workflow: DescribedWorkflow): string {
  return JSON.stringify(workflow, null, 2);
}

export function formatWorkflowDescription(
  workflow: WorkflowDefinition,
  options: WorkflowDescribeFormatOptions,
): string {
  const described = toDescribedWorkflow(workflow);

  if (options.format === "json") {
    return formatJson(described);
  }

  if (options.format === "tsv") {
    return formatTsv(described);
  }

  return formatCard(described);
}
