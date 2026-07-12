import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { parseCliArgs, readBoundedUtf8File } from "../src/args.js";

const defaultPluginControls = {
  profile: "default",
  enablePlugins: [],
  disablePlugins: [],
} as const;

describe("parseCliArgs", () => {
  it("parses no args as top-level help", () => {
    expect(parseCliArgs([])).toEqual({ kind: "help" });
  });

  it("parses help as top-level help", () => {
    expect(parseCliArgs(["help"])).toEqual({ kind: "help" });
  });

  it("parses top-level list", () => {
    expect(parseCliArgs(["list"])).toEqual({ kind: "list" });
  });

  it("parses list skills as the default skills list", () => {
    expect(parseCliArgs(["list", "skills"])).toEqual({
      kind: "skills_list",
      options: { format: "tsv", category: undefined, ...defaultPluginControls },
    });
  });

  it("parses list workflows as the default workflows list", () => {
    expect(parseCliArgs(["list", "workflows"])).toEqual({
      kind: "workflows_list",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("parses list plugins as the default plugins list", () => {
    expect(parseCliArgs(["list", "plugins"])).toEqual({
      kind: "plugins_list",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("forwards plugin controls through list aliases", () => {
    expect(
      parseCliArgs([
        "list",
        "plugins",
        "--profile",
        "minimal",
        "--enable-plugin",
        "core-reviewers",
      ])
    ).toEqual({
      kind: "plugins_list",
      options: {
        format: "tsv",
        profile: "minimal",
        enablePlugins: ["core-reviewers"],
        disablePlugins: [],
      },
    });
  });

  it("rejects unknown list targets", () => {
    expect(() => parseCliArgs(["list", "unknown"])).toThrow(
      "Unknown list target: unknown"
    );
  });

  it("parses skills as skills help", () => {
    expect(parseCliArgs(["skills"])).toEqual({ kind: "skills_help" });
  });

  it("parses skills help", () => {
    expect(parseCliArgs(["skills", "help"])).toEqual({ kind: "skills_help" });
  });

  it("parses workflows as workflows help", () => {
    expect(parseCliArgs(["workflows"])).toEqual({ kind: "workflows_help" });
  });

  it("parses workflows help", () => {
    expect(parseCliArgs(["workflows", "help"])).toEqual({
      kind: "workflows_help",
    });
  });

  it("parses plugins as plugins help", () => {
    expect(parseCliArgs(["plugins"])).toEqual({ kind: "plugins_help" });
  });

  it("parses plugins help", () => {
    expect(parseCliArgs(["plugins", "help"])).toEqual({ kind: "plugins_help" });
  });

  it("parses persistent plugin enable and disable commands", () => {
    expect(parseCliArgs(["plugins", "enable", "plugin-scanner-normalize"])).toEqual({
      kind: "plugins_enable",
      pluginName: "plugin-scanner-normalize",
    });
    expect(parseCliArgs(["plugins", "disable", "plugin-scanner-normalize"])).toEqual({
      kind: "plugins_disable",
      pluginName: "plugin-scanner-normalize",
    });
  });

  it("parses persistent plugin reset commands", () => {
    expect(parseCliArgs(["plugins", "reset", "plugin-scanner-normalize"])).toEqual({
      kind: "plugins_reset",
      pluginName: "plugin-scanner-normalize",
    });
    expect(parseCliArgs(["plugins", "reset", "--all"])).toEqual({
      kind: "plugins_reset_all",
    });
  });

  it("rejects malformed persistent plugin state commands", () => {
    expect(() => parseCliArgs(["plugins", "enable"])).toThrow(
      "Usage: plugins enable <plugin_name>",
    );
    expect(() => parseCliArgs(["plugins", "disable", "core-output", "extra"])).toThrow(
      "Usage: plugins disable <plugin_name>",
    );
    expect(() => parseCliArgs(["plugins", "reset"])).toThrow(
      "Usage: plugins reset (<plugin_name> | --all)",
    );
    expect(() => parseCliArgs(["plugins", "reset", "--unknown"])).toThrow(
      "Usage: plugins reset (<plugin_name> | --all)",
    );
    expect(() => parseCliArgs(["plugins", "reset", "--all", "extra"])).toThrow(
      "Usage: plugins reset (<plugin_name> | --all)",
    );
  });

  it("parses plugins list with default TSV format", () => {
    expect(parseCliArgs(["plugins", "list"])).toEqual({
      kind: "plugins_list",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("parses plugins list with table format", () => {
    expect(parseCliArgs(["plugins", "list", "--format", "table"])).toEqual({
      kind: "plugins_list",
      options: { format: "table", ...defaultPluginControls },
    });
  });

  it("parses plugins list with JSON format", () => {
    expect(parseCliArgs(["plugins", "list", "--format", "json"])).toEqual({
      kind: "plugins_list",
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses plugins list with a local profile", () => {
    expect(parseCliArgs(["plugins", "list", "--profile", "minimal"])).toEqual({
      kind: "plugins_list",
      options: { ...defaultPluginControls, format: "tsv", profile: "minimal" },
    });
  });

  it("rejects duplicate --profile flags on plugins list", () => {
    expect(() =>
      parseCliArgs([
        "plugins",
        "list",
        "--profile",
        "default",
        "--profile",
        "minimal",
      ])
    ).toThrow("Duplicate --profile flag");
  });

  it("rejects duplicate --format flags on plugins list", () => {
    expect(() =>
      parseCliArgs([
        "plugins",
        "list",
        "--format",
        "table",
        "--format",
        "json",
      ])
    ).toThrow("Duplicate --format flag");
  });

  it("rejects unexpected plugins list positionals", () => {
    expect(() => parseCliArgs(["plugins", "list", "extra"])).toThrow(
      "Unexpected argument: extra"
    );
  });

  it("parses skills list with default TSV format", () => {
    expect(parseCliArgs(["skills", "list"])).toEqual({
      kind: "skills_list",
      options: { format: "tsv", category: undefined, ...defaultPluginControls },
    });
  });

  it("parses skills list with table format", () => {
    expect(parseCliArgs(["skills", "list", "--format", "table"])).toEqual({
      kind: "skills_list",
      options: { format: "table", category: undefined, ...defaultPluginControls },
    });
  });

  it("parses skills list with JSON format", () => {
    expect(parseCliArgs(["skills", "list", "--format", "json"])).toEqual({
      kind: "skills_list",
      options: { format: "json", category: undefined, ...defaultPluginControls },
    });
  });

  it("parses skills list with TSV format", () => {
    expect(parseCliArgs(["skills", "list", "--format", "tsv"])).toEqual({
      kind: "skills_list",
      options: { format: "tsv", category: undefined, ...defaultPluginControls },
    });
  });

  it("parses skills list with category filter", () => {
    expect(parseCliArgs(["skills", "list", "--category", "parser"])).toEqual({
      kind: "skills_list",
      options: { format: "tsv", category: "parser", ...defaultPluginControls },
    });
  });

  it("parses skills list with category filter and format", () => {
    expect(
      parseCliArgs([
        "skills",
        "list",
        "--category",
        "transform",
        "--format",
        "table",
      ])
    ).toEqual({
      kind: "skills_list",
      options: { format: "table", category: "transform", ...defaultPluginControls },
    });
  });

  it("parses plugin controls on skills list", () => {
    expect(
      parseCliArgs([
        "skills",
        "list",
        "--profile",
        "minimal",
        "--enable-plugin",
        "core-reviewers",
        "--disable-plugin",
        "core-output",
      ])
    ).toEqual({
      kind: "skills_list",
      options: {
        format: "tsv",
        category: undefined,
        profile: "minimal",
        enablePlugins: ["core-reviewers"],
        disablePlugins: ["core-output"],
      },
    });
  });

  it("allows explicit disable to target the same plugin as explicit enable", () => {
    expect(
      parseCliArgs([
        "plugins",
        "list",
        "--enable-plugin",
        "core-output",
        "--disable-plugin",
        "core-output",
      ])
    ).toMatchObject({
      options: {
        enablePlugins: ["core-output"],
        disablePlugins: ["core-output"],
      },
    });
  });

  it("rejects duplicate plugin override values", () => {
    expect(() =>
      parseCliArgs([
        "plugins",
        "list",
        "--enable-plugin",
        "core-output",
        "--enable-plugin",
        "core-output",
      ])
    ).toThrow("Duplicate --enable-plugin value: core-output");
  });

  it("rejects unsupported list formats", () => {
    expect(() =>
      parseCliArgs(["skills", "list", "--format", "markdown"])
    ).toThrow("Unsupported --format value: markdown");
  });

  it("rejects unsupported list categories", () => {
    expect(() =>
      parseCliArgs(["skills", "list", "--category", "banana"])
    ).toThrow("Unsupported --category value: banana");
  });

  it("rejects duplicate --format flags on skills list", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "list",
        "--format",
        "table",
        "--format",
        "json",
      ])
    ).toThrow("Duplicate --format flag");
  });

  it("rejects duplicate --category flags", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "list",
        "--category",
        "parser",
        "--category",
        "transform",
      ])
    ).toThrow("Duplicate --category flag");
  });

  it("rejects unexpected skills list positionals", () => {
    expect(() => parseCliArgs(["skills", "list", "extra"])).toThrow(
      "Unexpected argument: extra"
    );
  });

  it("parses skills run with inline input and default JSON format", () => {
    expect(
      parseCliArgs(["skills", "run", "base64_decode", "--input", "SGVsbG8="])
    ).toEqual({
      kind: "skills_run",
      skillName: "base64_decode",
      input_source: { kind: "inline", value: "SGVsbG8=" },
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses skills run with file input and default JSON format", () => {
    expect(
      parseCliArgs(["skills", "run", "json_format", "--input-file", "input.json"])
    ).toEqual({
      kind: "skills_run",
      skillName: "json_format",
      input_source: { kind: "file", path: "input.json" },
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("does not reinterpret an input value that matches a plugin control flag", () => {
    expect(
      parseCliArgs(["skills", "run", "string_normalize", "--input", "--profile"])
    ).toEqual({
      kind: "skills_run",
      skillName: "string_normalize",
      input_source: { kind: "inline", value: "--profile" },
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses skills run with explicit JSON format", () => {
    expect(
      parseCliArgs([
        "skills",
        "run",
        "base64_encode",
        "--input",
        "Hello",
        "--format",
        "json",
      ])
    ).toEqual({
      kind: "skills_run",
      skillName: "base64_encode",
      input_source: { kind: "inline", value: "Hello" },
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses skills run with pretty format", () => {
    expect(
      parseCliArgs([
        "skills",
        "run",
        "base64_encode",
        "--format",
        "pretty",
        "--input",
        "Hello",
      ])
    ).toEqual({
      kind: "skills_run",
      skillName: "base64_encode",
      input_source: { kind: "inline", value: "Hello" },
      options: { format: "pretty", ...defaultPluginControls },
    });
  });

  it("parses skills run with pretty format and unsafe display", () => {
    expect(
      parseCliArgs([
        "skills",
        "run",
        "extract_iocs",
        "--format",
        "pretty",
        "--unsafe",
        "--input",
        "https://evil.example.com",
      ])
    ).toEqual({
      kind: "skills_run",
      skillName: "extract_iocs",
      input_source: { kind: "inline", value: "https://evil.example.com" },
      options: { format: "pretty", unsafe: true, ...defaultPluginControls },
    });
  });

  it("rejects unsafe display with JSON run output", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "extract_iocs",
        "--input",
        "https://evil.example.com",
        "--format",
        "json",
        "--unsafe",
      ])
    ).toThrow("--unsafe is only supported with --format pretty");
  });

  it("rejects duplicate unsafe flags on skills run", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "extract_iocs",
        "--input",
        "https://evil.example.com",
        "--format",
        "pretty",
        "--unsafe",
        "--unsafe",
      ])
    ).toThrow("Duplicate --unsafe flag");
  });

  it("rejects unsupported skills run formats", () => {
    expect(() =>
      parseCliArgs(["skills", "run", "json_format", "--input", "{}", "--format", "table"])
    ).toThrow("Unsupported --format value: table");
  });

  it("rejects duplicate --format flags on skills run", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "json_format",
        "--input",
        "{}",
        "--format",
        "json",
        "--format",
        "pretty",
      ])
    ).toThrow("Duplicate --format flag");
  });

  it("rejects category filters on skills run", () => {
    expect(() =>
      parseCliArgs(["skills", "run", "json_format", "--input", "{}", "--category", "transform"])
    ).toThrow("Unknown flag: --category");
  });

  it("rejects both inline and file input", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "json_format",
        "--input",
        "{}",
        "--input-file",
        "input.json",
      ])
    ).toThrow("Use either --input or --input-file, not both");
  });

  it("rejects missing input source", () => {
    expect(() => parseCliArgs(["skills", "run", "json_format"])).toThrow(
      "Usage: skills run <skill_name> (--input <value> | --input-file <path>) [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format json|pretty] [--unsafe]"
    );
  });

  it("rejects unknown flags", () => {
    expect(() =>
      parseCliArgs(["skills", "run", "base64_decode", "--wat", "SGVsbG8="])
    ).toThrow("Unknown flag: --wat");
  });

  it("rejects duplicate --input flags", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "base64_decode",
        "--input",
        "one",
        "--input",
        "two",
      ])
    ).toThrow("Duplicate --input flag");
  });

  it("rejects duplicate --input-file flags", () => {
    expect(() =>
      parseCliArgs([
        "skills",
        "run",
        "json_format",
        "--input-file",
        "one.json",
        "--input-file",
        "two.json",
      ])
    ).toThrow("Duplicate --input-file flag");
  });
  it("parses workflows list with default TSV format", () => {
    expect(parseCliArgs(["workflows", "list"])).toEqual({
      kind: "workflows_list",
      options: { format: "tsv", ...defaultPluginControls },
    });
  });

  it("parses workflows list with table format", () => {
    expect(parseCliArgs(["workflows", "list", "--format", "table"])).toEqual({
      kind: "workflows_list",
      options: { format: "table", ...defaultPluginControls },
    });
  });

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

  it("parses workflows run with file input", () => {
    expect(
      parseCliArgs([
        "workflows",
        "run",
        "browser_extension_review",
        "--input-file",
        "manifest.json",
      ])
    ).toEqual({
      kind: "workflows_run",
      workflowName: "browser_extension_review",
      input_source: { kind: "file", path: "manifest.json" },
      options: { format: "json", ...defaultPluginControls },
    });
  });

  it("parses plugin controls on workflow runs", () => {
    expect(
      parseCliArgs([
        "workflows",
        "run",
        "jwt_review",
        "--input",
        "token",
        "--profile",
        "minimal",
        "--enable-plugin",
        "core-reviewers",
      ])
    ).toEqual({
      kind: "workflows_run",
      workflowName: "jwt_review",
      input_source: { kind: "inline", value: "token" },
      options: {
        format: "json",
        profile: "minimal",
        enablePlugins: ["core-reviewers"],
        disablePlugins: [],
      },
    });
  });

  it("parses workflows run with pretty unsafe output", () => {
    expect(
      parseCliArgs([
        "workflows",
        "run",
        "browser_extension_review",
        "--input",
        "{}",
        "--format",
        "pretty",
        "--unsafe",
      ])
    ).toEqual({
      kind: "workflows_run",
      workflowName: "browser_extension_review",
      input_source: { kind: "inline", value: "{}" },
      options: { format: "pretty", unsafe: true, ...defaultPluginControls },
    });
  });

  it("rejects unsupported workflows list formats", () => {
    expect(() =>
      parseCliArgs(["workflows", "list", "--format", "pretty"])
    ).toThrow("Unsupported --format value: pretty");
  });

  it("rejects workflows run without input", () => {
    expect(() =>
      parseCliArgs(["workflows", "run", "browser_extension_review"])
    ).toThrow(
      "Usage: workflows run <workflow_name> (--input <value> | --input-file <path>) [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format json|pretty] [--unsafe]"
    );
  });

  it("rejects missing workflows describe name", () => {
    expect(() => parseCliArgs(["workflows", "describe"])).toThrow(
      "Usage: workflows describe <workflow_name> [--profile <profile>] [--enable-plugin <plugin>] [--disable-plugin <plugin>] [--format table|json|tsv]"
    );
  });

  it("rejects unsupported workflows describe formats", () => {
    expect(() => parseCliArgs(["workflows", "describe", "jwt_review", "--format", "pretty"])).toThrow(
      "Unsupported --format value: pretty"
    );
  });

  it("rejects unknown workflows subcommands", () => {
    expect(() => parseCliArgs(["workflows", "wat"])).toThrow(
      "Unknown workflows command: wat"
    );
  });

});

describe("readBoundedUtf8File", () => {
  it("reads a bounded UTF-8 file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "security-workbench-cli-"));

    try {
      const file = join(dir, "input.txt");
      await writeFile(file, "Hello from file", "utf8");

      await expect(readBoundedUtf8File(file, 1024)).resolves.toBe(
        "Hello from file"
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects directories", async () => {
    const dir = await mkdtemp(join(tmpdir(), "security-workbench-cli-"));

    try {
      await expect(readBoundedUtf8File(dir, 1024)).rejects.toThrow(
        "--input-file must point to a regular file"
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects oversized files before read", async () => {
    const dir = await mkdtemp(join(tmpdir(), "security-workbench-cli-"));

    try {
      const file = join(dir, "oversized.txt");
      await writeFile(file, "12345", "utf8");

      await expect(readBoundedUtf8File(file, 4)).rejects.toThrow(
        "Input file exceeds maximum size of 4 bytes before read"
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects invalid UTF-8", async () => {
    const dir = await mkdtemp(join(tmpdir(), "security-workbench-cli-"));

    try {
      const file = join(dir, "invalid.bin");
      await writeFile(file, Buffer.from([0xff, 0xfe, 0xfd]));

      await expect(readBoundedUtf8File(file, 1024)).rejects.toThrow(
        "Input file must be valid UTF-8"
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects empty file paths", async () => {
    await expect(readBoundedUtf8File("   ", 1024)).rejects.toThrow(
      "--input-file requires a non-empty path"
    );
  });
});
