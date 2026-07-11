import { lstat, open, opendir, realpath, type FileHandle } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { TextDecoder } from "node:util";
import {
  findDuplicatePluginSkillNames,
  validatePluginManifest,
  validatePluginManifestEntrypoints,
  type PluginManifest,
} from "@security-workbench/schemas";
import { ValidationError } from "./errors.js";

export const DEFAULT_MAX_WORKSPACE_PLUGINS = 128;
export const DEFAULT_MAX_PLUGIN_MANIFEST_BYTES = 256 * 1024;

const PLUGINS_DIRECTORY_NAME = "plugins";
const PLUGIN_MANIFEST_FILENAME = "plugin.security-workbench.json";

export interface WorkspacePluginDiscoveryOptions {
  readonly max_plugins?: number;
  readonly max_manifest_bytes?: number;
}

export interface WorkspacePluginDiscoveryRecord {
  readonly directory_name: string;
  readonly plugin_directory: string;
  readonly manifest_path: string;
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly manifest?: PluginManifest;
}

interface MutableWorkspacePluginDiscoveryRecord {
  directory_name: string;
  plugin_directory: string;
  manifest_path: string;
  valid: boolean;
  errors: string[];
  manifest?: PluginManifest;
}

interface ResolvedDiscoveryOptions {
  readonly maxPlugins: number;
  readonly maxManifestBytes: number;
}

function validatePositiveSafeInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ValidationError(`${name} must be a positive safe integer.`);
  }
}

function resolveOptions(options: WorkspacePluginDiscoveryOptions): ResolvedDiscoveryOptions {
  const maxPlugins = options.max_plugins ?? DEFAULT_MAX_WORKSPACE_PLUGINS;
  const maxManifestBytes = options.max_manifest_bytes ?? DEFAULT_MAX_PLUGIN_MANIFEST_BYTES;

  validatePositiveSafeInteger(maxPlugins, "Workspace plugin limit");
  validatePositiveSafeInteger(maxManifestBytes, "Plugin manifest byte limit");

  return { maxPlugins, maxManifestBytes };
}

function toPortableRelativePath(workspaceRoot: string, path: string): string {
  return relative(workspaceRoot, path).split(sep).join("/");
}

function isPathInside(parent: string, child: string): boolean {
  const relativePath = relative(parent, child);

  return (
    relativePath !== "" &&
    relativePath !== ".." &&
    !relativePath.startsWith(`..${sep}`) &&
    !isAbsolute(relativePath)
  );
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isMissingPathError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

async function readBoundedUtf8Manifest(
  manifestPath: string,
  maxBytes: number,
): Promise<{ content?: string; errors: string[] }> {
  let beforeOpen: Awaited<ReturnType<typeof lstat>>;

  try {
    beforeOpen = await lstat(manifestPath);
  } catch (error) {
    if (isMissingPathError(error)) {
      return { errors: ["Plugin manifest is missing."] };
    }

    return { errors: [`Unable to inspect plugin manifest: ${errorMessage(error)}`] };
  }

  if (beforeOpen.isSymbolicLink()) {
    return { errors: ["Plugin manifest must not be a symbolic link."] };
  }

  if (!beforeOpen.isFile()) {
    return { errors: ["Plugin manifest must be a regular file."] };
  }

  if (beforeOpen.size > maxBytes) {
    return {
      errors: [`Plugin manifest exceeds maximum size of ${maxBytes} bytes before read.`],
    };
  }

  let fileHandle: FileHandle;

  try {
    fileHandle = await open(manifestPath, "r");
  } catch (error) {
    return { errors: [`Unable to open plugin manifest: ${errorMessage(error)}`] };
  }

  try {
    const openedStat = await fileHandle.stat();

    if (!openedStat.isFile()) {
      return { errors: ["Plugin manifest must remain a regular file during discovery."] };
    }

    if (beforeOpen.dev !== openedStat.dev || beforeOpen.ino !== openedStat.ino) {
      return { errors: ["Plugin manifest changed while it was being opened."] };
    }

    if (openedStat.size > maxBytes) {
      return {
        errors: [`Plugin manifest exceeds maximum size of ${maxBytes} bytes before read.`],
      };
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
        return {
          errors: [`Plugin manifest exceeds maximum size of ${maxBytes} bytes during read.`],
        };
      }
    }

    const content = Buffer.concat(chunks, totalBytes);

    try {
      return {
        content: new TextDecoder("utf-8", { fatal: true }).decode(content),
        errors: [],
      };
    } catch {
      return { errors: ["Plugin manifest must be valid UTF-8."] };
    }
  } catch (error) {
    return { errors: [`Unable to read plugin manifest: ${errorMessage(error)}`] };
  } finally {
    await fileHandle.close();
  }
}

async function validateRuntimeEntrypoint(
  pluginRoot: string,
  entrypoint: string,
): Promise<readonly string[]> {
  const entrypointPath = resolve(pluginRoot, entrypoint);
  let resolvedPluginRoot: string;

  try {
    resolvedPluginRoot = await realpath(pluginRoot);
  } catch (error) {
    return [`Unable to resolve plugin directory: ${errorMessage(error)}`];
  }

  let resolvedEntrypoint: string;

  try {
    resolvedEntrypoint = await realpath(entrypointPath);
  } catch (error) {
    if (isMissingPathError(error)) {
      return [`Plugin entrypoint does not exist: ${entrypoint}`];
    }

    return [`Unable to resolve plugin entrypoint ${entrypoint}: ${errorMessage(error)}`];
  }

  if (!isPathInside(resolvedPluginRoot, resolvedEntrypoint)) {
    return [`Plugin entrypoint resolves outside the plugin directory: ${entrypoint}`];
  }

  try {
    const entrypointStat = await lstat(resolvedEntrypoint);

    if (!entrypointStat.isFile()) {
      return [`Plugin entrypoint must resolve to a regular file: ${entrypoint}`];
    }
  } catch (error) {
    return [`Unable to inspect plugin entrypoint ${entrypoint}: ${errorMessage(error)}`];
  }

  return [];
}

async function discoverPluginDirectory(
  workspaceRoot: string,
  pluginsRoot: string,
  resolvedPluginsRoot: string,
  directoryName: string,
  maxManifestBytes: number,
  directoryIsSymlink: boolean,
): Promise<MutableWorkspacePluginDiscoveryRecord> {
  const pluginRoot = join(pluginsRoot, directoryName);
  const manifestPath = join(pluginRoot, PLUGIN_MANIFEST_FILENAME);
  const record: MutableWorkspacePluginDiscoveryRecord = {
    directory_name: directoryName,
    plugin_directory: toPortableRelativePath(workspaceRoot, pluginRoot),
    manifest_path: toPortableRelativePath(workspaceRoot, manifestPath),
    valid: false,
    errors: [],
  };

  if (directoryIsSymlink) {
    record.errors.push("Workspace plugin directory must not be a symbolic link.");
    return record;
  }

  try {
    const pluginDirectoryStat = await lstat(pluginRoot);

    if (pluginDirectoryStat.isSymbolicLink()) {
      record.errors.push("Workspace plugin directory must not be a symbolic link.");
      return record;
    }

    if (!pluginDirectoryStat.isDirectory()) {
      record.errors.push("Workspace plugin path must remain a directory during discovery.");
      return record;
    }
  } catch (error) {
    record.errors.push(`Unable to inspect workspace plugin directory: ${errorMessage(error)}`);
    return record;
  }

  let resolvedPluginRoot: string;

  try {
    resolvedPluginRoot = await realpath(pluginRoot);
  } catch (error) {
    record.errors.push(`Unable to resolve workspace plugin directory: ${errorMessage(error)}`);
    return record;
  }

  if (!isPathInside(resolvedPluginsRoot, resolvedPluginRoot)) {
    record.errors.push("Workspace plugin directory resolves outside the plugins directory.");
    return record;
  }

  const manifestRead = await readBoundedUtf8Manifest(manifestPath, maxManifestBytes);

  if (manifestRead.content === undefined) {
    record.errors.push(...manifestRead.errors);
    return record;
  }

  let parsedManifest: unknown;

  try {
    parsedManifest = JSON.parse(manifestRead.content) as unknown;
  } catch {
    record.errors.push("Plugin manifest must contain valid JSON.");
    return record;
  }

  const shapeResult = validatePluginManifest(parsedManifest);

  if (!shapeResult.valid) {
    record.errors.push(...shapeResult.errors);
    return record;
  }

  const manifest = parsedManifest as PluginManifest;
  record.manifest = manifest;

  const declarationResult = validatePluginManifestEntrypoints(manifest);
  if (!declarationResult.valid) {
    record.errors.push(...declarationResult.errors);
    return record;
  }

  record.errors.push(...(await validateRuntimeEntrypoint(pluginRoot, manifest.entrypoint)));
  record.valid = record.errors.length === 0;

  return record;
}

function addDuplicateErrors(records: MutableWorkspacePluginDiscoveryRecord[]): void {
  const recordsWithManifest = records.filter(
    (record): record is MutableWorkspacePluginDiscoveryRecord & { manifest: PluginManifest } =>
      record.manifest !== undefined,
  );

  const byPluginName = new Map<string, MutableWorkspacePluginDiscoveryRecord[]>();
  const byPackageName = new Map<string, MutableWorkspacePluginDiscoveryRecord[]>();

  for (const record of recordsWithManifest) {
    const pluginNameOwners = byPluginName.get(record.manifest.name) ?? [];
    pluginNameOwners.push(record);
    byPluginName.set(record.manifest.name, pluginNameOwners);

    const packageNameOwners = byPackageName.get(record.manifest.package_name) ?? [];
    packageNameOwners.push(record);
    byPackageName.set(record.manifest.package_name, packageNameOwners);
  }

  for (const [pluginName, owners] of byPluginName) {
    if (owners.length < 2) {
      continue;
    }

    const directories = owners.map((record) => record.directory_name).sort().join(", ");
    const message =
      `Plugin name ${pluginName} is declared by multiple workspace directories: ${directories}.`;

    for (const owner of owners) {
      owner.errors.push(message);
      owner.valid = false;
    }
  }

  for (const [packageName, owners] of byPackageName) {
    if (owners.length < 2) {
      continue;
    }

    const directories = owners.map((record) => record.directory_name).sort().join(", ");
    const message =
      `Plugin package_name ${packageName} is declared by multiple workspace directories: ${directories}.`;

    for (const owner of owners) {
      owner.errors.push(message);
      owner.valid = false;
    }
  }

  for (const duplicate of findDuplicatePluginSkillNames(
    recordsWithManifest.map((record) => record.manifest),
  )) {
    const message =
      `Plugin skill ${duplicate.name} is declared by multiple plugins: ${duplicate.plugins.join(", ")}.`;

    for (const record of recordsWithManifest) {
      if (record.manifest.skills.some((skill) => skill.name === duplicate.name)) {
        record.errors.push(message);
        record.valid = false;
      }
    }
  }
}

export async function discoverWorkspacePlugins(
  workspaceRoot: string,
  options: WorkspacePluginDiscoveryOptions = {},
): Promise<readonly WorkspacePluginDiscoveryRecord[]> {
  if (workspaceRoot.trim() === "") {
    throw new ValidationError("Workspace root must be a non-empty path.");
  }

  const { maxPlugins, maxManifestBytes } = resolveOptions(options);
  const requestedWorkspaceRoot = resolve(workspaceRoot);
  let resolvedWorkspaceRoot: string;

  try {
    resolvedWorkspaceRoot = await realpath(requestedWorkspaceRoot);
  } catch (error) {
    throw new ValidationError(`Unable to resolve workspace root: ${errorMessage(error)}`);
  }

  const pluginsRoot = join(resolvedWorkspaceRoot, PLUGINS_DIRECTORY_NAME);
  const candidates: Array<{ directoryName: string; isSymlink: boolean }> = [];
  let pluginsDirectoryStat: Awaited<ReturnType<typeof lstat>>;

  try {
    pluginsDirectoryStat = await lstat(pluginsRoot);

    if (pluginsDirectoryStat.isSymbolicLink()) {
      throw new ValidationError("Workspace plugins directory must not be a symbolic link.");
    }

    if (!pluginsDirectoryStat.isDirectory()) {
      throw new ValidationError("Workspace plugins path must be a directory.");
    }
  } catch (error) {
    if (error instanceof ValidationError) {
      throw error;
    }

    throw new ValidationError(
      `Unable to inspect workspace plugins directory: ${errorMessage(error)}`,
    );
  }

  let resolvedPluginsRoot: string;

  try {
    resolvedPluginsRoot = await realpath(pluginsRoot);
  } catch (error) {
    throw new ValidationError(
      `Unable to resolve workspace plugins directory: ${errorMessage(error)}`,
    );
  }

  if (!isPathInside(resolvedWorkspaceRoot, resolvedPluginsRoot)) {
    throw new ValidationError("Workspace plugins directory resolves outside the workspace root.");
  }

  let directory: Awaited<ReturnType<typeof opendir>>;

  try {
    directory = await opendir(pluginsRoot);

    let openedDirectoryStat: Awaited<ReturnType<typeof lstat>>;
    try {
      openedDirectoryStat = await lstat(pluginsRoot);
    } catch (error) {
      await directory.close().catch(() => undefined);
      throw error;
    }

    if (
      openedDirectoryStat.isSymbolicLink() ||
      !openedDirectoryStat.isDirectory() ||
      openedDirectoryStat.dev !== pluginsDirectoryStat.dev ||
      openedDirectoryStat.ino !== pluginsDirectoryStat.ino
    ) {
      await directory.close().catch(() => undefined);
      throw new ValidationError("Workspace plugins directory changed while it was being opened.");
    }
  } catch (error) {
    if (error instanceof ValidationError) {
      throw error;
    }

    throw new ValidationError(
      `Unable to open workspace plugins directory: ${errorMessage(error)}`,
    );
  }

  try {
    for await (const entry of directory) {
      if (entry.name.startsWith(".")) {
        continue;
      }

      if (!entry.isDirectory() && !entry.isSymbolicLink()) {
        continue;
      }

      candidates.push({
        directoryName: entry.name,
        isSymlink: entry.isSymbolicLink(),
      });

      if (candidates.length > maxPlugins) {
        throw new ValidationError(
          `Workspace plugin count exceeds maximum of ${maxPlugins}.`,
        );
      }
    }
  } finally {
    await directory.close().catch(() => undefined);
  }

  candidates.sort((left, right) => left.directoryName.localeCompare(right.directoryName));

  const records: MutableWorkspacePluginDiscoveryRecord[] = [];

  for (const candidate of candidates) {
    records.push(
      await discoverPluginDirectory(
        resolvedWorkspaceRoot,
        pluginsRoot,
        resolvedPluginsRoot,
        candidate.directoryName,
        maxManifestBytes,
        candidate.isSymlink,
      ),
    );
  }

  addDuplicateErrors(records);

  return records.map((record) => ({
    directory_name: record.directory_name,
    plugin_directory: record.plugin_directory,
    manifest_path: record.manifest_path,
    valid: record.valid,
    errors: [...record.errors],
    ...(record.manifest === undefined ? {} : { manifest: record.manifest }),
  }));
}
