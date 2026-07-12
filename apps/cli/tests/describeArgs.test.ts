import { describe, expect, it } from "vitest";
import { parseCliArgs } from "../src/args.js";

const defaultPluginControls = {
  profile: "default",
  enablePlugins: [],
  disablePlugins: [],
} as const;

describe("parseCliArgs skills describe", () => {
  it("parses skills describe with default table format", () => {
    expect(parseCliArgs(["skills", "describe", "parse_jwt"])).toEqual({
      kind: "skills_describe",
      skillName: "parse_jwt",
      options: { format: "table", ...defaultPluginControls },
    });
  });

  it("parses skills describe with JSON format", () => {
    expect(
      parseCliArgs(["skills", "describe", "parse_jwt", "--format", "json"])
    ).toEqual({
      kind: "skills_describe",
      skillName: "parse_jwt",
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses skills describe with TSV format", () => {
    expect(
      parseCliArgs(["skills", "describe", "parse_jwt", "--format", "tsv"])
    ).toEqual({
      kind: "skills_describe",
      skillName: "parse_jwt",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("rejects missing skill name", () => {
    expect(() => parseCliArgs(["skills", "describe"])).toThrow(
      "Usage: skills describe <skill_name> [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format table|json|tsv]"
    );
  });

  it("rejects unsupported formats", () => {
    expect(() =>
      parseCliArgs(["skills", "describe", "parse_jwt", "--format", "markdown"])
    ).toThrow("Unsupported --format value: markdown");
  });

  it("rejects duplicate format flags", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "describe",
        "parse_jwt",
        "--format",
        "table",
        "--format",
        "json",
      ])
    ).toThrow("Duplicate --format flag");
  });

  it("rejects category filters on describe", () => {
    expect(() =>
      parseCliArgs(["skills", "describe", "parse_jwt", "--category", "parser"])
    ).toThrow("Unknown flag: --category");
  });

  it("rejects unexpected describe positionals", () => {
    expect(() =>
      parseCliArgs(["skills", "describe", "parse_jwt", "extra"])
    ).toThrow("Unexpected argument: extra");
  });
});


describe("parseCliArgs workflows describe", () => {
  it("parses workflows describe with default table format", () => {
    expect(parseCliArgs(["workflows", "describe", "jwt_review"])).toEqual({
      kind: "workflows_describe",
      workflowName: "jwt_review",
      options: { format: "table", ...defaultPluginControls },
    });
  });

  it("parses workflows describe with JSON format", () => {
    expect(parseCliArgs(["workflows", "describe", "jwt_review", "--format", "json"])).toEqual({
      kind: "workflows_describe",
      workflowName: "jwt_review",
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("rejects missing workflow name", () => {
    expect(() => parseCliArgs(["workflows", "describe"])).toThrow(
      "Usage: workflows describe <workflow_name> [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format table|json|tsv]"
    );
  });

  it("rejects unexpected workflow describe positionals", () => {
    expect(() =>
      parseCliArgs(["workflows", "describe", "jwt_review", "extra"])
    ).toThrow("Unexpected argument: extra");
  });
});

describe("parseCliArgs plugins describe", () => {
  it("parses plugins describe with default table format", () => {
    expect(parseCliArgs(["plugins", "describe", "core-utilities"])).toEqual({
      kind: "plugins_describe",
      pluginName: "core-utilities",
      options: { format: "table", ...defaultPluginControls },
    });
  });

  it("parses plugins describe with JSON format", () => {
    expect(
      parseCliArgs(["plugins", "describe", "core-utilities", "--format", "json"])
    ).toEqual({
      kind: "plugins_describe",
      pluginName: "core-utilities",
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses plugins describe with TSV format", () => {
    expect(
      parseCliArgs(["plugins", "describe", "core-utilities", "--format", "tsv"])
    ).toEqual({
      kind: "plugins_describe",
      pluginName: "core-utilities",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("parses plugins describe with a local profile", () => {
    expect(
      parseCliArgs(["plugins", "describe", "core-utilities", "--profile", "minimal"])
    ).toEqual({
      kind: "plugins_describe",
      pluginName: "core-utilities",
      options: { ...defaultPluginControls, format: "table", profile: "minimal" },
    });
  });

  it("parses explicit plugin controls on describe", () => {
    expect(
      parseCliArgs([
        "plugins",
        "describe",
        "core-reviewers",
        "--profile",
        "minimal",
        "--enable-plugin",
        "core-reviewers",
        "--disable-plugin",
        "core-output",
      ])
    ).toEqual({
      kind: "plugins_describe",
      pluginName: "core-reviewers",
      options: {
        format: "table",
        profile: "minimal",
        enablePlugins: ["core-reviewers"],
        disablePlugins: ["core-output"],
      },
    });
  });

  it("rejects duplicate plugin describe profile flags", () => {
    expect(() =>
      parseCliArgs([
        "plugins",
        "describe",
        "core-utilities",
        "--profile",
        "default",
        "--profile",
        "minimal",
      ])
    ).toThrow("Duplicate --profile flag");
  });

  it("rejects missing plugin name", () => {
    expect(() => parseCliArgs(["plugins", "describe"])).toThrow(
      "Usage: plugins describe <plugin_name> [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format table|json|tsv]"
    );
  });

  it("rejects unsupported plugin describe formats", () => {
    expect(() =>
      parseCliArgs(["plugins", "describe", "core-utilities", "--format", "markdown"])
    ).toThrow("Unsupported --format value: markdown");
  });

  it("rejects unexpected plugin describe positionals", () => {
    expect(() =>
      parseCliArgs(["plugins", "describe", "core-utilities", "extra"])
    ).toThrow("Unexpected argument: extra");
  });
});
