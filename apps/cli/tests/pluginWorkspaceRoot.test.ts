import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { resolvePluginWorkspaceRoot } from "../src/pluginWorkspaceRoot.js";

const temporaryDirectories: string[] = [];

async function temporaryDirectory(prefix: string): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), prefix));
  temporaryDirectories.push(directory);
  return directory;
}

async function createPluginRoot(
  root: string,
  packageName: "security-workbench" | "@security-workbench/cli",
): Promise<void> {
  await mkdir(join(root, "plugins"), { recursive: true });
  await writeFile(
    join(root, "package.json"),
    `${JSON.stringify({ name: packageName, version: "0.1.0" }, null, 2)}\n`,
    "utf8",
  );
}

function moduleUrl(directory: string): string {
  return pathToFileURL(join(directory, "dist", "main.js")).href;
}

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map(async (directory) => {
      await rm(directory, { recursive: true, force: true });
    }),
  );
});

describe("resolvePluginWorkspaceRoot", () => {
  it("finds a source workspace by walking upward from the current directory", async () => {
    const workspace = await temporaryDirectory("security-workbench-workspace-");
    const nestedCwd = join(workspace, "apps", "cli");
    const unrelatedModule = await temporaryDirectory("security-workbench-module-");

    await createPluginRoot(workspace, "security-workbench");
    await mkdir(nestedCwd, { recursive: true });
    await mkdir(join(unrelatedModule, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: nestedCwd,
        module_url: moduleUrl(unrelatedModule),
      }),
    ).resolves.toBe(workspace);
  });

  it("finds a source workspace from the CLI module location", async () => {
    const unrelatedCwd = await temporaryDirectory("security-workbench-cwd-");
    const workspace = await temporaryDirectory("security-workbench-module-workspace-");
    const moduleDirectory = join(workspace, "apps", "cli");

    await createPluginRoot(workspace, "security-workbench");
    await mkdir(join(moduleDirectory, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: unrelatedCwd,
        module_url: moduleUrl(moduleDirectory),
      }),
    ).resolves.toBe(workspace);
  });

  it("supports a packaged CLI root that bundles first-party plugin manifests", async () => {
    const unrelatedCwd = await temporaryDirectory("security-workbench-cwd-");
    const packageRoot = await temporaryDirectory("security-workbench-cli-package-");

    await createPluginRoot(packageRoot, "@security-workbench/cli");
    await mkdir(join(packageRoot, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: unrelatedCwd,
        module_url: moduleUrl(packageRoot),
      }),
    ).resolves.toBe(packageRoot);
  });

  it("prefers the installed module workspace over an unrelated current workspace", async () => {
    const currentWorkspace = await temporaryDirectory("security-workbench-current-");
    const installedWorkspace = await temporaryDirectory("security-workbench-installed-");

    await createPluginRoot(currentWorkspace, "security-workbench");
    await createPluginRoot(installedWorkspace, "@security-workbench/cli");
    await mkdir(join(currentWorkspace, "nested"), { recursive: true });
    await mkdir(join(installedWorkspace, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: join(currentWorkspace, "nested"),
        module_url: moduleUrl(installedWorkspace),
      }),
    ).resolves.toBe(installedWorkspace);
  });

  it("does not treat an unrelated package with a plugins directory as Security Workbench", async () => {
    const unrelated = await temporaryDirectory("unrelated-package-");
    const moduleDirectory = await temporaryDirectory("unrelated-module-");

    await mkdir(join(unrelated, "plugins"), { recursive: true });
    await writeFile(
      join(unrelated, "package.json"),
      `${JSON.stringify({ name: "unrelated-package" })}\n`,
      "utf8",
    );
    await mkdir(join(moduleDirectory, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: unrelated,
        module_url: moduleUrl(moduleDirectory),
      }),
    ).rejects.toThrow(
      "Unable to locate a Security Workbench plugin root.",
    );
  });

  it("skips a candidate with a symlinked plugins directory", async () => {
    const candidate = await temporaryDirectory("security-workbench-symlink-candidate-");
    const externalPlugins = await temporaryDirectory("security-workbench-external-plugins-");
    const fallback = await temporaryDirectory("security-workbench-fallback-");

    await writeFile(
      join(candidate, "package.json"),
      `${JSON.stringify({ name: "security-workbench" })}\n`,
      "utf8",
    );
    await symlink(externalPlugins, join(candidate, "plugins"), "dir");
    await createPluginRoot(fallback, "@security-workbench/cli");
    await mkdir(join(fallback, "dist"), { recursive: true });

    await expect(
      resolvePluginWorkspaceRoot({
        cwd: candidate,
        module_url: moduleUrl(fallback),
      }),
    ).resolves.toBe(fallback);
  });

  it("rejects invalid traversal limits", async () => {
    await expect(
      resolvePluginWorkspaceRoot({ max_parent_directories: 0 }),
    ).rejects.toThrow(
      "Plugin workspace parent-directory limit must be a positive safe integer.",
    );
  });
});
