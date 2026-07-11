import { lstat, open, realpath, type FileHandle } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { TextDecoder } from "node:util";
import { fileURLToPath } from "node:url";
import { ValidationError } from "@security-workbench/core";

const PACKAGE_JSON_FILENAME = "package.json";
const PLUGINS_DIRECTORY_NAME = "plugins";
const DEFAULT_MAX_PARENT_DIRECTORIES = 64;
const MAX_PACKAGE_JSON_BYTES = 64 * 1024;
const SECURITY_WORKBENCH_PACKAGE_NAMES = new Set([
  "security-workbench",
  "@security-workbench/cli",
]);

export interface PluginWorkspaceRootOptions {
  readonly cwd?: string;
  readonly module_url?: string;
  readonly max_parent_directories?: number;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function validateMaxParentDirectories(value: number): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ValidationError(
      "Plugin workspace parent-directory limit must be a positive safe integer.",
    );
  }
}

async function readBoundedPackageName(packageJsonPath: string): Promise<string | undefined> {
  let beforeOpen: Awaited<ReturnType<typeof lstat>>;

  try {
    beforeOpen = await lstat(packageJsonPath);
  } catch {
    return undefined;
  }

  if (beforeOpen.isSymbolicLink() || !beforeOpen.isFile()) {
    return undefined;
  }

  if (beforeOpen.size > MAX_PACKAGE_JSON_BYTES) {
    return undefined;
  }

  let fileHandle: FileHandle;

  try {
    fileHandle = await open(packageJsonPath, "r");
  } catch {
    return undefined;
  }

  try {
    const openedStat = await fileHandle.stat();

    if (
      !openedStat.isFile() ||
      beforeOpen.dev !== openedStat.dev ||
      beforeOpen.ino !== openedStat.ino ||
      openedStat.size > MAX_PACKAGE_JSON_BYTES
    ) {
      return undefined;
    }

    const chunks: Buffer[] = [];
    const scratch = Buffer.allocUnsafe(Math.min(16 * 1024, MAX_PACKAGE_JSON_BYTES + 1));
    let totalBytes = 0;

    while (totalBytes <= MAX_PACKAGE_JSON_BYTES) {
      const bytesToRead = Math.min(
        scratch.byteLength,
        MAX_PACKAGE_JSON_BYTES + 1 - totalBytes,
      );

      if (bytesToRead <= 0) {
        break;
      }

      const { bytesRead } = await fileHandle.read(
        scratch,
        0,
        bytesToRead,
        null,
      );

      if (bytesRead === 0) {
        break;
      }

      totalBytes += bytesRead;
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));

      if (totalBytes > MAX_PACKAGE_JSON_BYTES) {
        return undefined;
      }
    }

    let content: string;

    try {
      content = new TextDecoder("utf-8", { fatal: true }).decode(
        Buffer.concat(chunks, totalBytes),
      );
    } catch {
      return undefined;
    }

    let parsed: unknown;

    try {
      parsed = JSON.parse(content) as unknown;
    } catch {
      return undefined;
    }

    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed) ||
      !("name" in parsed) ||
      typeof (parsed as { name?: unknown }).name !== "string"
    ) {
      return undefined;
    }

    return (parsed as { name: string }).name;
  } catch {
    return undefined;
  } finally {
    await fileHandle.close();
  }
}

async function isPluginWorkspaceRoot(candidate: string): Promise<boolean> {
  const packageName = await readBoundedPackageName(
    join(candidate, PACKAGE_JSON_FILENAME),
  );

  if (
    packageName === undefined ||
    !SECURITY_WORKBENCH_PACKAGE_NAMES.has(packageName)
  ) {
    return false;
  }

  try {
    const pluginsStat = await lstat(join(candidate, PLUGINS_DIRECTORY_NAME));
    return pluginsStat.isDirectory() && !pluginsStat.isSymbolicLink();
  } catch {
    return false;
  }
}

async function resolveStartDirectory(startDirectory: string): Promise<string> {
  try {
    return await realpath(resolve(startDirectory));
  } catch (error) {
    throw new ValidationError(
      `Unable to resolve plugin workspace search path ${startDirectory}: ${errorMessage(error)}`,
    );
  }
}

async function findPluginWorkspaceRoot(
  startDirectory: string,
  maxParentDirectories: number,
): Promise<string | undefined> {
  let current = await resolveStartDirectory(startDirectory);

  for (let visited = 0; visited < maxParentDirectories; visited += 1) {
    if (await isPluginWorkspaceRoot(current)) {
      return current;
    }

    const parent = dirname(current);
    if (parent === current) {
      break;
    }

    current = parent;
  }

  return undefined;
}

export async function resolvePluginWorkspaceRoot(
  options: PluginWorkspaceRootOptions = {},
): Promise<string> {
  const cwd = options.cwd ?? process.cwd();
  const moduleUrl = options.module_url ?? import.meta.url;
  const maxParentDirectories =
    options.max_parent_directories ?? DEFAULT_MAX_PARENT_DIRECTORIES;

  validateMaxParentDirectories(maxParentDirectories);

  let moduleDirectory: string;

  try {
    moduleDirectory = dirname(fileURLToPath(moduleUrl));
  } catch (error) {
    throw new ValidationError(
      `Unable to resolve CLI module location for plugin discovery: ${errorMessage(error)}`,
    );
  }

  const searchStarts = [moduleDirectory, cwd];
  const searched = new Set<string>();

  for (const startDirectory of searchStarts) {
    const resolvedStart = await resolveStartDirectory(startDirectory);

    if (searched.has(resolvedStart)) {
      continue;
    }

    searched.add(resolvedStart);
    const workspaceRoot = await findPluginWorkspaceRoot(
      resolvedStart,
      maxParentDirectories,
    );

    if (workspaceRoot !== undefined) {
      return workspaceRoot;
    }
  }

  throw new ValidationError(
    "Unable to locate a Security Workbench plugin root. Run from a source checkout or use a CLI distribution that bundles the first-party plugins directory.",
  );
}
