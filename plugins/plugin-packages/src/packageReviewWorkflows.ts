import type { WorkflowDefinition } from "@security-workbench/schemas";

export const packageManifestReviewWorkflow: WorkflowDefinition = {
  name: "package_manifest_review",
  version: "0.1.0",
  description: "Parse a package.json manifest and review observed package metadata.",
  discovery: {
    summary: "Review package.json metadata.",
    about: "Parses a package.json manifest and reviews local package metadata and install-surface signals.",
    use_cases: ["You have package.json content and want local package review signals."],
    inputs: ["package.json text."],
    output: "Package review display model and complete JSON run output.",
    limits: [
      "Does not install packages.",
      "Does not query registries.",
      "Does not perform vulnerability lookup.",
    ],
  },
  steps: [
    { id: "parse", skill: "parse_package_json" },
    { id: "review", skill: "review_package", input_from: "parse" },
  ],
};

export const lockfileReviewWorkflow: WorkflowDefinition = {
  name: "lockfile_review",
  version: "0.1.0",
  description: "Parse a package lockfile and review observed lockfile inventory metadata.",
  discovery: {
    summary: "Review package lockfile metadata.",
    about: "Parses npm, pnpm, or Yarn lockfile content and reviews local package inventory signals.",
    use_cases: ["You have lockfile content and want local package inventory review signals."],
    inputs: ["package-lock.json, pnpm-lock.yaml, or yarn.lock text."],
    output: "Package review display model and complete JSON run output.",
    limits: [
      "Does not install packages.",
      "Does not query registries.",
      "Does not perform vulnerability lookup.",
    ],
  },
  steps: [
    { id: "parse", skill: "parse_lockfiles" },
    { id: "review", skill: "review_package", input_from: "parse" },
  ],
};
