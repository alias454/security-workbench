import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { PluginManifest } from "@security-workbench/schemas";
import {
  discoverWorkspacePlugins,
  type WorkspacePluginDiscoveryRecord,
} from "../src/workspacePluginDiscovery.js";

const temporaryDirectories: string[] = [];

function manifestFor(
  name: string,
  overrides: Partial<PluginManifest> = {},
): PluginManifest {
  return {
    manifest_version: "1",
    name,
    package_name: `@security-workbench/${name}`,
    version: "0.1.0",
    description: `Test plugin ${name}.`,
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
      hosted_default: "allowlist_only",
      notes: ["Test fixture."],
    },
    skills: [
      {
        name: `${name.replaceAll("-", "_")}_skill`,
        category: "parser",
        description: `Parse ${name} test input.`,
        entrypoint: "testSkill",
      },
    ],
    ...overrides,
  };
}

async function createWorkspace(): Promise<string> {
  const workspaceRoot = await mkdtemp(join(tmpdir(), "security-workbench-discovery-"));
  temporaryDirectories.push(workspaceRoot);
  await mkdir(join(workspaceRoot, "plugins"));
  return workspaceRoot;
}

async function createPlugin(
  workspaceRoot: string,
  directoryName: string,
  manifest: PluginManifest = manifestFor(directoryName),
  options: { createEntrypoint?: boolean; manifestContent?: string | Uint8Array } = {},
): Promise<void> {
  const pluginRoot = join(workspaceRoot, "plugins", directoryName);
  await mkdir(pluginRoot, { recursive: true });

  const manifestContent =
    options.manifestContent ?? `${JSON.stringify(manifest, null, 2)}\n`;
  await writeFile(join(pluginRoot, "plugin.security-workbench.json"), manifestContent);

  if (options.createEntrypoint ?? true) {
    const entrypointPath = join(pluginRoot, manifest.entrypoint);
    await mkdir(dirname(entrypointPath), { recursive: true });
    await writeFile(entrypointPath, "export const skills = [];\n");
  }
}

function getRecord(
  records: readonly WorkspacePluginDiscoveryRecord[],
  directoryName: string,
): WorkspacePluginDiscoveryRecord {
  const record = records.find((candidate) => candidate.directory_name === directoryName);
  expect(record, `missing discovery record for ${directoryName}`).toBeDefined();
  return record as WorkspacePluginDiscoveryRecord;
}

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map(async (directory) => {
      await rm(directory, { recursive: true, force: true });
    }),
  );
});

describe("discoverWorkspacePlugins", () => {
  it("discovers valid direct-child workspace plugins in deterministic order", async () => {
    const workspaceRoot = await createWorkspace();
    await createPlugin(workspaceRoot, "plugin-zeta");
    await createPlugin(workspaceRoot, "plugin-alpha");
    await writeFile(join(workspaceRoot, "plugins", "README.md"), "not a plugin\n");

    const records = await discoverWorkspacePlugins(workspaceRoot);

    expect(records.map((record) => record.directory_name)).toEqual([
      "plugin-alpha",
      "plugin-zeta",
    ]);
    expect(records.every((record) => record.valid)).toBe(true);
    expect(records[0]).toMatchObject({
      plugin_directory: "plugins/plugin-alpha",
      manifest_path: "plugins/plugin-alpha/plugin.security-workbench.json",
      errors: [],
      manifest: {
        name: "plugin-alpha",
        entrypoint: "dist/index.js",
      },
    });
  });

  it("returns an empty catalog for an empty workspace plugins directory", async () => {
    const workspaceRoot = await createWorkspace();

    expect(await discoverWorkspacePlugins(workspaceRoot)).toEqual([]);
  });

  it("reports missing, malformed, and schema-invalid manifests without loading code", async () => {
    const workspaceRoot = await createWorkspace();
    await mkdir(join(workspaceRoot, "plugins", "missing-manifest"));
    await createPlugin(workspaceRoot, "malformed-json", manifestFor("malformed-json"), {
      createEntrypoint: false,
      manifestContent: "{not-json",
    });
    await createPlugin(workspaceRoot, "invalid-schema", manifestFor("invalid-schema"), {
      createEntrypoint: false,
      manifestContent: JSON.stringify({ manifest_version: "1" }),
    });

    const records = await discoverWorkspacePlugins(workspaceRoot);

    expect(getRecord(records, "missing-manifest")).toMatchObject({
      valid: false,
      errors: ["Plugin manifest is missing."],
    });
    expect(getRecord(records, "malformed-json").errors).toEqual([
      "Plugin manifest must contain valid JSON.",
    ]);
    expect(getRecord(records, "invalid-schema").errors).toContain(
      "Plugin name must be a non-empty string.",
    );
  });

  it(
    "fails closed when the declared runtime entrypoint is missing or escapes through a symlink",
    async () => {
      const workspaceRoot = await createWorkspace();
      await createPlugin(
        workspaceRoot,
        "missing-entrypoint",
        manifestFor("missing-entrypoint"),
        { createEntrypoint: false },
      );

      const outsideDirectory = join(workspaceRoot, "outside");
      await mkdir(outsideDirectory);
      await writeFile(join(outsideDirectory, "index.js"), "export const skills = [];\n");

      const escapingPluginRoot = join(workspaceRoot, "plugins", "escaping-entrypoint");
      await mkdir(escapingPluginRoot);
      await writeFile(
        join(escapingPluginRoot, "plugin.security-workbench.json"),
        `${JSON.stringify(manifestFor("escaping-entrypoint"), null, 2)}\n`,
      );
      await symlink(outsideDirectory, join(escapingPluginRoot, "dist"), "dir");

      const records = await discoverWorkspacePlugins(workspaceRoot);

      expect(getRecord(records, "missing-entrypoint").errors).toEqual([
        "Plugin entrypoint does not exist: dist/index.js",
      ]);
      expect(getRecord(records, "escaping-entrypoint").errors).toEqual([
        "Plugin entrypoint resolves outside the plugin directory: dist/index.js",
      ]);
    },
  );

  it("marks duplicate plugin identities, package names, and skill names invalid", async () => {
    const workspaceRoot = await createWorkspace();
    const sharedSkill = {
      name: "shared_skill",
      category: "parser" as const,
      description: "Duplicate test skill.",
      entrypoint: "sharedSkill",
    };

    await createPlugin(
      workspaceRoot,
      "plugin-one",
      manifestFor("duplicate-plugin", {
        package_name: "@security-workbench/duplicate-package",
        skills: [sharedSkill],
      }),
    );
    await createPlugin(
      workspaceRoot,
      "plugin-two",
      manifestFor("duplicate-plugin", {
        package_name: "@security-workbench/duplicate-package",
      }),
    );
    await createPlugin(
      workspaceRoot,
      "plugin-three",
      manifestFor("plugin-three", {
        skills: [sharedSkill],
      }),
    );

    const records = await discoverWorkspacePlugins(workspaceRoot);
    const pluginOne = getRecord(records, "plugin-one");
    const pluginTwo = getRecord(records, "plugin-two");
    const pluginThree = getRecord(records, "plugin-three");

    expect(pluginOne.valid).toBe(false);
    expect(pluginOne.errors).toContain(
      "Plugin name duplicate-plugin is declared by multiple workspace directories: plugin-one, plugin-two.",
    );
    expect(pluginOne.errors).toContain(
      "Plugin package_name @security-workbench/duplicate-package is declared by " +
        "multiple workspace directories: plugin-one, plugin-two.",
    );
    expect(pluginOne.errors).toContain(
      "Plugin skill shared_skill is declared by multiple plugins: duplicate-plugin, plugin-three.",
    );

    expect(pluginTwo.valid).toBe(false);
    expect(pluginTwo.errors).toContain(
      "Plugin name duplicate-plugin is declared by multiple workspace directories: plugin-one, plugin-two.",
    );
    expect(pluginTwo.errors).toContain(
      "Plugin package_name @security-workbench/duplicate-package is declared by " +
        "multiple workspace directories: plugin-one, plugin-two.",
    );

    expect(pluginThree.valid).toBe(false);
    expect(pluginThree.errors).toEqual([
      "Plugin skill shared_skill is declared by multiple plugins: duplicate-plugin, plugin-three.",
    ]);
  });

  it("bounds manifest reads and rejects non-UTF-8 manifest content", async () => {
    const workspaceRoot = await createWorkspace();
    await createPlugin(workspaceRoot, "oversized", manifestFor("oversized"), {
      createEntrypoint: false,
    });
    await createPlugin(workspaceRoot, "invalid-utf8", manifestFor("invalid-utf8"), {
      createEntrypoint: false,
      manifestContent: new Uint8Array([0xc3, 0x28]),
    });

    const records = await discoverWorkspacePlugins(workspaceRoot, {
      max_manifest_bytes: 128,
    });

    expect(getRecord(records, "oversized").errors).toEqual([
      "Plugin manifest exceeds maximum size of 128 bytes before read.",
    ]);
    expect(getRecord(records, "invalid-utf8").errors).toEqual([
      "Plugin manifest must be valid UTF-8.",
    ]);
  });

  it("rejects symbolic-link plugin directories and manifest files", async () => {
    const linkedPluginsWorkspace = await createWorkspace();
    const linkedPluginsTarget = join(linkedPluginsWorkspace, "external-plugins");
    await rm(join(linkedPluginsWorkspace, "plugins"), { recursive: true, force: true });
    await mkdir(linkedPluginsTarget);
    await symlink(linkedPluginsTarget, join(linkedPluginsWorkspace, "plugins"), "dir");

    await expect(discoverWorkspacePlugins(linkedPluginsWorkspace)).rejects.toThrow(
      "Workspace plugins directory must not be a symbolic link.",
    );

    const workspaceRoot = await createWorkspace();
    const externalPluginRoot = join(workspaceRoot, "external-plugin");
    await mkdir(externalPluginRoot);
    await symlink(
      externalPluginRoot,
      join(workspaceRoot, "plugins", "linked-plugin"),
      "dir",
    );

    const linkedManifestPluginRoot = join(workspaceRoot, "plugins", "linked-manifest");
    await mkdir(linkedManifestPluginRoot);
    const externalManifest = join(workspaceRoot, "external-manifest.json");
    await writeFile(externalManifest, `${JSON.stringify(manifestFor("linked-manifest"))}\n`);
    await symlink(
      externalManifest,
      join(linkedManifestPluginRoot, "plugin.security-workbench.json"),
      "file",
    );

    const records = await discoverWorkspacePlugins(workspaceRoot);

    expect(getRecord(records, "linked-plugin").errors).toEqual([
      "Workspace plugin directory must not be a symbolic link.",
    ]);
    expect(getRecord(records, "linked-manifest").errors).toEqual([
      "Plugin manifest must not be a symbolic link.",
    ]);
  });

  it("rejects invalid limits and workspace plugin counts above the configured bound", async () => {
    const workspaceRoot = await createWorkspace();
    await createPlugin(workspaceRoot, "plugin-one");
    await createPlugin(workspaceRoot, "plugin-two");

    await expect(
      discoverWorkspacePlugins(workspaceRoot, { max_plugins: 1 }),
    ).rejects.toThrow("Workspace plugin count exceeds maximum of 1.");
    await expect(
      discoverWorkspacePlugins(workspaceRoot, { max_manifest_bytes: 0 }),
    ).rejects.toThrow("Plugin manifest byte limit must be a positive safe integer.");
    await expect(discoverWorkspacePlugins(" ")).rejects.toThrow(
      "Workspace root must be a non-empty path.",
    );
  });
});
