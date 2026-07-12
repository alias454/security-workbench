import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LOCAL_PLUGIN_CONFIG_VERSION,
  readLocalPluginConfiguration,
  resetAllPersistedPluginStates,
  resetPersistedPluginState,
  resolveLocalPluginConfigPath,
  setPersistedPluginState,
  validateLocalPluginConfiguration,
  writeLocalPluginConfiguration,
} from "../src/pluginConfig.js";

const temporaryRoots: string[] = [];

async function temporaryRoot(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "security-workbench-plugin-config-"));
  temporaryRoots.push(root);
  return root;
}

afterEach(async () => {
  await Promise.all(temporaryRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe("resolveLocalPluginConfigPath", () => {
  it("uses XDG_CONFIG_HOME when configured", () => {
    expect(
      resolveLocalPluginConfigPath({
        env: { XDG_CONFIG_HOME: "/tmp/example-config" },
        home_directory: "/home/example",
      }),
    ).toBe("/tmp/example-config/security-workbench/config.json");
  });

  it("falls back to the user home configuration directory", () => {
    expect(
      resolveLocalPluginConfigPath({
        env: {},
        home_directory: "/home/example",
      }),
    ).toBe("/home/example/.config/security-workbench/config.json");
  });

  it("rejects a relative XDG_CONFIG_HOME", () => {
    expect(() =>
      resolveLocalPluginConfigPath({
        env: { XDG_CONFIG_HOME: "relative/path" },
        home_directory: "/home/example",
      }),
    ).toThrow("XDG_CONFIG_HOME must be an absolute path.");
  });
});

describe("local plugin configuration validation", () => {
  it("accepts the narrow versioned schema", () => {
    expect(
      validateLocalPluginConfiguration({
        config_version: LOCAL_PLUGIN_CONFIG_VERSION,
        plugins: {
          enabled: ["plugin-a"],
          disabled: ["plugin-b"],
        },
      }),
    ).toEqual({
      config_version: "1",
      plugins: {
        enabled: ["plugin-a"],
        disabled: ["plugin-b"],
      },
    });
  });

  it("rejects unknown fields, duplicates, overlap, and invalid names", () => {
    expect(() =>
      validateLocalPluginConfiguration({
        config_version: "1",
        plugins: { enabled: [], disabled: [] },
        extra: true,
      }),
    ).toThrow("Local configuration contains unsupported field: extra");

    expect(() =>
      validateLocalPluginConfiguration({
        config_version: "1",
        plugins: { enabled: ["plugin-a", "plugin-a"], disabled: [] },
      }),
    ).toThrow("contains duplicate plugin: plugin-a");

    expect(() =>
      validateLocalPluginConfiguration({
        config_version: "1",
        plugins: { enabled: ["plugin-a"], disabled: ["plugin-a"] },
      }),
    ).toThrow("cannot enable and disable the same plugin: plugin-a");

    expect(() =>
      validateLocalPluginConfiguration({
        config_version: "1",
        plugins: { enabled: ["../plugin-a"], disabled: [] },
      }),
    ).toThrow("contains an invalid plugin name");
  });
});

describe("local plugin configuration persistence", () => {
  it("returns empty settings when the configuration is missing", async () => {
    const root = await temporaryRoot();
    const configPath = join(root, "security-workbench", "config.json");

    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: [] },
    });
  });

  it("writes atomically with restricted file permissions", async () => {
    const root = await temporaryRoot();
    const configPath = join(root, "security-workbench", "config.json");

    await writeLocalPluginConfiguration(configPath, {
      config_version: "1",
      plugins: { enabled: ["plugin-a"], disabled: [] },
    });

    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: ["plugin-a"], disabled: [] },
    });
    const fileStats = await stat(configPath);
    expect(fileStats.mode & 0o777).toBe(0o600);
    const directoryEntries = await readdir(join(root, "security-workbench"));
    expect(directoryEntries).toEqual(["config.json"]);
  });

  it("enables and disables idempotently while removing the opposite state", async () => {
    const root = await temporaryRoot();
    const configPath = join(root, "security-workbench", "config.json");

    await setPersistedPluginState(configPath, "plugin-b", "enabled");
    await setPersistedPluginState(configPath, "plugin-a", "enabled");
    await setPersistedPluginState(configPath, "plugin-a", "enabled");
    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: ["plugin-a", "plugin-b"], disabled: [] },
    });

    await setPersistedPluginState(configPath, "plugin-a", "disabled");
    await setPersistedPluginState(configPath, "plugin-a", "disabled");
    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: ["plugin-b"], disabled: ["plugin-a"] },
    });
  });


  it("resets one plugin override and deletes an empty configuration", async () => {
    const root = await temporaryRoot();
    const configPath = join(root, "security-workbench", "config.json");

    await setPersistedPluginState(configPath, "plugin-a", "enabled");
    await setPersistedPluginState(configPath, "plugin-b", "disabled");
    await resetPersistedPluginState(configPath, "plugin-a");
    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: ["plugin-b"] },
    });

    await resetPersistedPluginState(configPath, "plugin-b");
    await expect(lstat(configPath)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(readLocalPluginConfiguration(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: [] },
    });

    await resetPersistedPluginState(configPath, "plugin-b");
    await expect(lstat(configPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("resets every plugin override by deleting the configuration", async () => {
    const root = await temporaryRoot();
    const configPath = join(root, "security-workbench", "config.json");

    await setPersistedPluginState(configPath, "plugin-a", "enabled");
    await setPersistedPluginState(configPath, "plugin-b", "disabled");
    await expect(resetAllPersistedPluginStates(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: [] },
    });
    await expect(lstat(configPath)).rejects.toMatchObject({ code: "ENOENT" });

    await expect(resetAllPersistedPluginStates(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: [] },
    });
  });

  it("uses reset all to recover from malformed configuration", async () => {
    const root = await temporaryRoot();
    const configDirectory = join(root, "security-workbench");
    const configPath = join(configDirectory, "config.json");
    await mkdir(configDirectory, { recursive: true });
    await writeFile(configPath, "{bad json", "utf8");

    await expect(resetAllPersistedPluginStates(configPath)).resolves.toEqual({
      config_version: "1",
      plugins: { enabled: [], disabled: [] },
    });
    await expect(lstat(configPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("rejects malformed, oversized, and unsupported configuration", async () => {
    const root = await temporaryRoot();
    const configDirectory = join(root, "security-workbench");
    const configPath = join(configDirectory, "config.json");
    await mkdir(configDirectory, { recursive: true });

    await writeFile(configPath, "{bad json", "utf8");
    await expect(readLocalPluginConfiguration(configPath)).rejects.toThrow(
      "Local configuration is not valid JSON",
    );

    await writeFile(
      configPath,
      JSON.stringify({ config_version: "2", plugins: { enabled: [], disabled: [] } }),
      "utf8",
    );
    await expect(readLocalPluginConfiguration(configPath)).rejects.toThrow(
      "Unsupported local configuration version: 2",
    );

    await writeFile(configPath, "x".repeat(32), "utf8");
    await expect(
      readLocalPluginConfiguration(configPath, { max_bytes: 16 }),
    ).rejects.toThrow("exceeds maximum size of 16 bytes");
  });

  it("rejects a symbolic-link configuration file for reads and writes", async () => {
    const root = await temporaryRoot();
    const configDirectory = join(root, "security-workbench");
    const configPath = join(configDirectory, "config.json");
    const targetPath = join(root, "target.json");
    await mkdir(configDirectory, { recursive: true });
    await writeFile(
      targetPath,
      JSON.stringify({ config_version: "1", plugins: { enabled: [], disabled: [] } }),
      "utf8",
    );
    await symlink(targetPath, configPath);

    expect((await lstat(configPath)).isSymbolicLink()).toBe(true);
    await expect(readLocalPluginConfiguration(configPath)).rejects.toThrow(
      "must not be a symbolic link",
    );
    await expect(
      writeLocalPluginConfiguration(configPath, {
        config_version: "1",
        plugins: { enabled: [], disabled: [] },
      }),
    ).rejects.toThrow("must not be a symbolic link");
    await expect(resetAllPersistedPluginStates(configPath)).rejects.toThrow(
      "must not be a symbolic link",
    );
    await expect(readFile(targetPath, "utf8")).resolves.toContain('"config_version":"1"');
  });
});
