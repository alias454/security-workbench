import { constants } from "node:fs";
import {
  lstat,
  mkdir,
  open,
  rename,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { ValidationError } from "@security-workbench/core";

export const LOCAL_PLUGIN_CONFIG_VERSION = "1" as const;
export const DEFAULT_MAX_LOCAL_PLUGIN_CONFIG_BYTES = 64 * 1024;
export const DEFAULT_MAX_CONFIGURED_PLUGINS = 256;
export const DEFAULT_MAX_PLUGIN_NAME_LENGTH = 128;

export interface LocalPluginConfiguration {
  readonly config_version: typeof LOCAL_PLUGIN_CONFIG_VERSION;
  readonly plugins: {
    readonly enabled: readonly string[];
    readonly disabled: readonly string[];
  };
}

export interface LocalPluginConfigPathOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly home_directory?: string;
}

export interface LocalPluginConfigReadOptions {
  readonly max_bytes?: number;
  readonly max_plugins?: number;
  readonly max_plugin_name_length?: number;
}

export type PersistedPluginState = "enabled" | "disabled";

function emptyConfiguration(): LocalPluginConfiguration {
  return {
    config_version: LOCAL_PLUGIN_CONFIG_VERSION,
    plugins: {
      enabled: [],
      disabled: [],
    },
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertPositiveSafeInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ValidationError(`${name} must be a positive safe integer.`);
  }
}

function assertExactKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
): void {
  const allowedKeys = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw new ValidationError(`${path} contains unsupported field: ${key}`);
    }
  }

  for (const key of allowed) {
    if (!(key in value)) {
      throw new ValidationError(`${path}.${key} is required.`);
    }
  }
}

function validatePluginNames(
  value: unknown,
  path: string,
  maxPlugins: number,
  maxPluginNameLength: number,
): string[] {
  if (!Array.isArray(value)) {
    throw new ValidationError(`${path} must be an array of plugin names.`);
  }

  if (value.length > maxPlugins) {
    throw new ValidationError(`${path} exceeds maximum of ${maxPlugins} plugins.`);
  }

  const seen = new Set<string>();
  const names: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.trim() === "") {
      throw new ValidationError(`${path} must contain non-empty plugin names.`);
    }

    if (entry.length > maxPluginNameLength) {
      throw new ValidationError(
        `${path} contains a plugin name longer than ${maxPluginNameLength} characters.`,
      );
    }

    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(entry)) {
      throw new ValidationError(`${path} contains an invalid plugin name: ${entry}`);
    }

    if (seen.has(entry)) {
      throw new ValidationError(`${path} contains duplicate plugin: ${entry}`);
    }

    seen.add(entry);
    names.push(entry);
  }

  return names;
}

export function validateLocalPluginConfiguration(
  value: unknown,
  options: LocalPluginConfigReadOptions = {},
): LocalPluginConfiguration {
  const maxPlugins = options.max_plugins ?? DEFAULT_MAX_CONFIGURED_PLUGINS;
  const maxPluginNameLength =
    options.max_plugin_name_length ?? DEFAULT_MAX_PLUGIN_NAME_LENGTH;
  assertPositiveSafeInteger(maxPlugins, "max_plugins");
  assertPositiveSafeInteger(maxPluginNameLength, "max_plugin_name_length");

  if (!isRecord(value)) {
    throw new ValidationError("Local configuration must be a JSON object.");
  }
  assertExactKeys(value, ["config_version", "plugins"], "Local configuration");

  if (value.config_version !== LOCAL_PLUGIN_CONFIG_VERSION) {
    throw new ValidationError(
      `Unsupported local configuration version: ${String(value.config_version)}`,
    );
  }

  if (!isRecord(value.plugins)) {
    throw new ValidationError("Local configuration.plugins must be an object.");
  }
  assertExactKeys(value.plugins, ["enabled", "disabled"], "Local configuration.plugins");

  const enabled = validatePluginNames(
    value.plugins.enabled,
    "Local configuration.plugins.enabled",
    maxPlugins,
    maxPluginNameLength,
  );
  const disabled = validatePluginNames(
    value.plugins.disabled,
    "Local configuration.plugins.disabled",
    maxPlugins,
    maxPluginNameLength,
  );
  const disabledSet = new Set(disabled);
  const overlap = enabled.find((name) => disabledSet.has(name));
  if (overlap !== undefined) {
    throw new ValidationError(
      `Local configuration cannot enable and disable the same plugin: ${overlap}`,
    );
  }

  return {
    config_version: LOCAL_PLUGIN_CONFIG_VERSION,
    plugins: { enabled, disabled },
  };
}

export function resolveLocalPluginConfigPath(
  options: LocalPluginConfigPathOptions = {},
): string {
  const env = options.env ?? process.env;
  const configuredBase = env.XDG_CONFIG_HOME?.trim();
  let configBase: string;

  if (configuredBase !== undefined && configuredBase !== "") {
    if (!isAbsolute(configuredBase)) {
      throw new ValidationError("XDG_CONFIG_HOME must be an absolute path.");
    }
    configBase = resolve(configuredBase);
  } else {
    const homeDirectory = options.home_directory ?? homedir();
    if (homeDirectory.trim() === "" || !isAbsolute(homeDirectory)) {
      throw new ValidationError("Home directory must be an absolute path.");
    }
    configBase = join(resolve(homeDirectory), ".config");
  }

  return join(configBase, "security-workbench", "config.json");
}

async function lstatOptional(path: string) {
  try {
    return await lstat(path);
  } catch (error) {
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "ENOENT"
    ) {
      return undefined;
    }
    throw error;
  }
}

async function readBoundedFile(
  file: FileHandle,
  maxBytes: number,
): Promise<string> {
  const stats = await file.stat();
  if (!stats.isFile()) {
    throw new ValidationError("Local configuration path must be a regular file.");
  }
  if (stats.size > maxBytes) {
    throw new ValidationError(
      `Local configuration exceeds maximum size of ${maxBytes} bytes.`,
    );
  }

  const buffer = Buffer.alloc(maxBytes + 1);
  let totalBytesRead = 0;
  while (totalBytesRead < buffer.length) {
    const { bytesRead } = await file.read(
      buffer,
      totalBytesRead,
      buffer.length - totalBytesRead,
      totalBytesRead,
    );
    if (bytesRead === 0) {
      break;
    }
    totalBytesRead += bytesRead;
  }

  if (totalBytesRead > maxBytes) {
    throw new ValidationError(
      `Local configuration exceeds maximum size of ${maxBytes} bytes.`,
    );
  }

  return buffer.subarray(0, totalBytesRead).toString("utf8");
}

export async function readLocalPluginConfiguration(
  configPath: string,
  options: LocalPluginConfigReadOptions = {},
): Promise<LocalPluginConfiguration> {
  const maxBytes = options.max_bytes ?? DEFAULT_MAX_LOCAL_PLUGIN_CONFIG_BYTES;
  assertPositiveSafeInteger(maxBytes, "max_bytes");

  const stats = await lstatOptional(configPath);
  if (stats === undefined) {
    return emptyConfiguration();
  }
  if (stats.isSymbolicLink()) {
    throw new ValidationError(`Local configuration must not be a symbolic link: ${configPath}`);
  }
  if (!stats.isFile()) {
    throw new ValidationError(`Local configuration path must be a regular file: ${configPath}`);
  }

  let file: FileHandle | undefined;
  try {
    file = await open(configPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    const source = await readBoundedFile(file, maxBytes);
    let parsed: unknown;
    try {
      parsed = JSON.parse(source);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new ValidationError(`Local configuration is not valid JSON: ${message}`);
    }
    return validateLocalPluginConfiguration(parsed, options);
  } finally {
    await file?.close();
  }
}

async function rejectSymlinkedDestination(configPath: string): Promise<void> {
  const stats = await lstatOptional(configPath);
  if (stats?.isSymbolicLink()) {
    throw new ValidationError(`Local configuration must not be a symbolic link: ${configPath}`);
  }
  if (stats !== undefined && !stats.isFile()) {
    throw new ValidationError(`Local configuration path must be a regular file: ${configPath}`);
  }
}

export async function writeLocalPluginConfiguration(
  configPath: string,
  configuration: LocalPluginConfiguration,
): Promise<void> {
  const validated = validateLocalPluginConfiguration(configuration);
  const configDirectory = dirname(configPath);
  await mkdir(configDirectory, { recursive: true, mode: 0o700 });
  await rejectSymlinkedDestination(configPath);

  const temporaryPath = join(
    configDirectory,
    `.config.json.${process.pid}.${randomUUID()}.tmp`,
  );
  let file: FileHandle | undefined;
  let temporaryCreated = false;

  try {
    file = await open(
      temporaryPath,
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW,
      0o600,
    );
    temporaryCreated = true;
    await file.writeFile(`${JSON.stringify(validated, null, 2)}\n`, "utf8");
    await file.sync();
    await file.close();
    file = undefined;

    await rejectSymlinkedDestination(configPath);
    await rename(temporaryPath, configPath);
    temporaryCreated = false;
  } finally {
    await file?.close();
    if (temporaryCreated) {
      await unlink(temporaryPath).catch(() => undefined);
    }
  }
}

export async function setPersistedPluginState(
  configPath: string,
  pluginName: string,
  state: PersistedPluginState,
): Promise<LocalPluginConfiguration> {
  const current = await readLocalPluginConfiguration(configPath);
  const enabled = new Set(current.plugins.enabled);
  const disabled = new Set(current.plugins.disabled);

  if (state === "enabled") {
    disabled.delete(pluginName);
    enabled.add(pluginName);
  } else {
    enabled.delete(pluginName);
    disabled.add(pluginName);
  }

  const updated: LocalPluginConfiguration = {
    config_version: LOCAL_PLUGIN_CONFIG_VERSION,
    plugins: {
      enabled: [...enabled].sort(),
      disabled: [...disabled].sort(),
    },
  };
  await writeLocalPluginConfiguration(configPath, updated);
  return updated;
}

export async function removeLocalPluginConfiguration(
  configPath: string,
): Promise<boolean> {
  const stats = await lstatOptional(configPath);
  if (stats === undefined) {
    return false;
  }
  if (stats.isSymbolicLink()) {
    throw new ValidationError(`Local configuration must not be a symbolic link: ${configPath}`);
  }
  if (!stats.isFile()) {
    throw new ValidationError(`Local configuration path must be a regular file: ${configPath}`);
  }

  await unlink(configPath);
  return true;
}

export async function resetPersistedPluginState(
  configPath: string,
  pluginName: string,
): Promise<LocalPluginConfiguration> {
  const current = await readLocalPluginConfiguration(configPath);
  const enabled = current.plugins.enabled.filter((name) => name !== pluginName);
  const disabled = current.plugins.disabled.filter((name) => name !== pluginName);
  const updated: LocalPluginConfiguration = {
    config_version: LOCAL_PLUGIN_CONFIG_VERSION,
    plugins: { enabled, disabled },
  };

  if (enabled.length === 0 && disabled.length === 0) {
    await removeLocalPluginConfiguration(configPath);
  } else {
    await writeLocalPluginConfiguration(configPath, updated);
  }

  return updated;
}

export async function resetAllPersistedPluginStates(
  configPath: string,
): Promise<LocalPluginConfiguration> {
  await removeLocalPluginConfiguration(configPath);
  return emptyConfiguration();
}
