import { describe, expect, it } from "vitest";
import { validatePluginManifest, validateWorkflowDefinition } from "../src/index.js";

const baseManifest = {
  manifest_version: "1",
  name: "example-plugin",
  package_name: "@example/plugin",
  version: "0.1.0",
  description: "Example plugin.",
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
    hosted_default: "disabled",
    notes: [],
  },
  skills: [
    {
      name: "parse_example",
      category: "parser",
      description: "Parse example artifacts.",
      entrypoint: "parseExample",
    },
  ],
};

describe("discovery metadata validation", () => {
  it("accepts plugin skill discovery metadata", () => {
    expect(validatePluginManifest({
      ...baseManifest,
      skills: [
        {
          ...baseManifest.skills[0],
          discovery: {
            summary: "Parse examples.",
            about: "Parses example artifacts.",
            use_cases: ["You have an example artifact."],
            limits: ["Does not enrich artifacts."],
          },
        },
      ],
    }).valid).toBe(true);
  });

  it("rejects malformed plugin discovery metadata", () => {
    const result = validatePluginManifest({
      ...baseManifest,
      skills: [
        {
          ...baseManifest.skills[0],
          discovery: {
            summary: ["not a string"],
            limits: "not an array",
          },
        },
      ],
    });

    expect(result.valid).toBe(false);
    expect(result.errors).toContain("Plugin skills[0].discovery.summary must be a string when provided.");
    expect(result.errors).toContain("Plugin skills[0].discovery.limits must be an array of strings when provided.");
  });

  it("accepts workflow discovery metadata", () => {
    expect(validateWorkflowDefinition({
      name: "example_workflow",
      version: "0.1.0",
      description: "Run example workflow.",
      discovery: {
        summary: "Run examples.",
        about: "Runs an example workflow.",
        use_cases: ["You have example input."],
        inputs: ["Example text."],
        output: "Example output.",
        limits: ["Does not enrich artifacts."],
      },
      steps: [{ id: "parse", skill: "parse_example" }],
    }, { knownSkillNames: ["parse_example"] }).valid).toBe(true);
  });

  it("rejects malformed workflow discovery metadata", () => {
    const result = validateWorkflowDefinition({
      name: "example_workflow",
      version: "0.1.0",
      description: "Run example workflow.",
      discovery: {
        inputs: "not an array",
        output: ["not a string"],
      },
      steps: [{ id: "parse", skill: "parse_example" }],
    }, { knownSkillNames: ["parse_example"] });

    expect(result.valid).toBe(false);
    expect(result.errors).toContain("Workflow 'example_workflow' discovery.inputs must be an array of strings when provided.");
    expect(result.errors).toContain("Workflow 'example_workflow' discovery.output must be a string when provided.");
  });
});
