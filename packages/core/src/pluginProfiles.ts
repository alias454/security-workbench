import type { PluginProfileDefinition } from "@security-workbench/schemas";
import { ValidationError } from "./errors.js";
import type { WorkspacePluginDiscoveryRecord } from "./workspacePluginDiscovery.js";

export const DEFAULT_MAX_PLUGIN_PROFILES = 64;
export const DEFAULT_MAX_PROFILE_PLUGINS = 256;

export interface PluginProfileResolutionOptions {
  readonly max_profiles?: number;
  readonly max_plugins_per_profile?: number;
}

export interface ProfiledWorkspacePluginDiscoveryRecord
  extends WorkspacePluginDiscoveryRecord {
  readonly profile_name: string;
  readonly profile_included: boolean;
}

export interface WorkspacePluginProfileResolution {
  readonly profile: PluginProfileDefinition;
  readonly plugins: readonly ProfiledWorkspacePluginDiscoveryRecord[];
}

function assertPositiveSafeInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ValidationError(`${name} must be a positive safe integer.`);
  }
}

function pluginIdentity(record: WorkspacePluginDiscoveryRecord): string {
  return record.manifest?.name ?? record.directory_name;
}

function validateProfiles(
  profiles: readonly PluginProfileDefinition[],
  records: readonly WorkspacePluginDiscoveryRecord[],
  options: PluginProfileResolutionOptions,
): void {
  const maxProfiles = options.max_profiles ?? DEFAULT_MAX_PLUGIN_PROFILES;
  const maxPluginsPerProfile =
    options.max_plugins_per_profile ?? DEFAULT_MAX_PROFILE_PLUGINS;

  assertPositiveSafeInteger(maxProfiles, "max_profiles");
  assertPositiveSafeInteger(maxPluginsPerProfile, "max_plugins_per_profile");

  if (profiles.length === 0) {
    throw new ValidationError("At least one plugin profile is required.");
  }

  if (profiles.length > maxProfiles) {
    throw new ValidationError(`Plugin profile count exceeds maximum of ${maxProfiles}.`);
  }

  const knownPlugins = new Set(records.map(pluginIdentity));
  const profileNames = new Set<string>();

  for (const profile of profiles) {
    if (profile.name.trim() === "") {
      throw new ValidationError("Plugin profile name must be a non-empty string.");
    }

    if (profile.description.trim() === "") {
      throw new ValidationError(
        `Plugin profile ${profile.name} description must be a non-empty string.`,
      );
    }

    if (profileNames.has(profile.name)) {
      throw new ValidationError(`Duplicate plugin profile name: ${profile.name}`);
    }
    profileNames.add(profile.name);

    if (profile.plugins.length > maxPluginsPerProfile) {
      throw new ValidationError(
        `Plugin profile ${profile.name} exceeds maximum of ${maxPluginsPerProfile} plugins.`,
      );
    }

    const pluginNames = new Set<string>();
    for (const pluginName of profile.plugins) {
      if (pluginName.trim() === "") {
        throw new ValidationError(
          `Plugin profile ${profile.name} contains an empty plugin name.`,
        );
      }

      if (pluginNames.has(pluginName)) {
        throw new ValidationError(
          `Plugin profile ${profile.name} contains duplicate plugin: ${pluginName}`,
        );
      }
      pluginNames.add(pluginName);

      if (!knownPlugins.has(pluginName)) {
        throw new ValidationError(
          `Plugin profile ${profile.name} references unknown workspace plugin: ${pluginName}`,
        );
      }
    }
  }
}

export function resolvePluginProfile(
  records: readonly WorkspacePluginDiscoveryRecord[],
  profiles: readonly PluginProfileDefinition[],
  profileName: string,
  options: PluginProfileResolutionOptions = {},
): WorkspacePluginProfileResolution {
  if (profileName.trim() === "") {
    throw new ValidationError("Plugin profile name must be a non-empty string.");
  }

  validateProfiles(profiles, records, options);

  const profile = profiles.find((candidate) => candidate.name === profileName);
  if (profile === undefined) {
    throw new ValidationError(`Unknown plugin profile: ${profileName}`);
  }

  const includedPlugins = new Set(profile.plugins);

  return {
    profile,
    plugins: records.map((record) => ({
      ...record,
      profile_name: profile.name,
      profile_included: includedPlugins.has(pluginIdentity(record)),
    })),
  };
}
