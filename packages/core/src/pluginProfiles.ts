import type { PluginProfileDefinition, PluginState } from "@security-workbench/schemas";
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

export const DEFAULT_MAX_PLUGIN_OVERRIDES = 256;

export type PluginSelectionReason =
  | "profile"
  | "explicit_enable"
  | "explicit_disable"
  | "invalid";

export interface LocalPluginSelectionOptions {
  readonly enable_plugins?: readonly string[];
  readonly disable_plugins?: readonly string[];
  readonly max_overrides?: number;
}

export interface ResolvedWorkspacePluginRecord
  extends ProfiledWorkspacePluginDiscoveryRecord {
  readonly state: PluginState;
  readonly enabled: boolean;
  readonly explicitly_enabled: boolean;
  readonly explicitly_disabled: boolean;
  readonly selection_reason: PluginSelectionReason;
  readonly selection_notes: readonly string[];
}

function validateOverrideNames(
  values: readonly string[],
  label: string,
  knownPlugins: ReadonlySet<string>,
  maxOverrides: number,
): Set<string> {
  if (values.length > maxOverrides) {
    throw new ValidationError(`${label} count exceeds maximum of ${maxOverrides}.`);
  }

  const result = new Set<string>();
  for (const value of values) {
    if (value.trim() === "") {
      throw new ValidationError(`${label} contains an empty plugin name.`);
    }

    if (result.has(value)) {
      throw new ValidationError(`${label} contains duplicate plugin: ${value}`);
    }

    if (!knownPlugins.has(value)) {
      throw new ValidationError(`${label} references unknown workspace plugin: ${value}`);
    }

    result.add(value);
  }

  return result;
}

export function resolveLocalPluginSelection(
  records: readonly ProfiledWorkspacePluginDiscoveryRecord[],
  options: LocalPluginSelectionOptions = {},
): readonly ResolvedWorkspacePluginRecord[] {
  const maxOverrides = options.max_overrides ?? DEFAULT_MAX_PLUGIN_OVERRIDES;
  assertPositiveSafeInteger(maxOverrides, "max_overrides");

  const knownPlugins = new Set(records.map(pluginIdentity));
  const enabledOverrides = validateOverrideNames(
    options.enable_plugins ?? [],
    "enable_plugins",
    knownPlugins,
    maxOverrides,
  );
  const disabledOverrides = validateOverrideNames(
    options.disable_plugins ?? [],
    "disable_plugins",
    knownPlugins,
    maxOverrides,
  );

  return records.map((record) => {
    const name = pluginIdentity(record);
    const explicitlyEnabled = enabledOverrides.has(name);
    const explicitlyDisabled = disabledOverrides.has(name);

    if (!record.valid) {
      return {
        ...record,
        state:
          record.manifest === undefined
            ? "missing_or_invalid_manifest"
            : "invalid",
        enabled: false,
        explicitly_enabled: explicitlyEnabled,
        explicitly_disabled: explicitlyDisabled,
        selection_reason: "invalid",
        selection_notes: [...record.errors],
      };
    }

    if (explicitlyDisabled) {
      return {
        ...record,
        state: "disabled",
        enabled: false,
        explicitly_enabled: explicitlyEnabled,
        explicitly_disabled: true,
        selection_reason: "explicit_disable",
        selection_notes: [
          explicitlyEnabled
            ? "Explicit disable overrides explicit enable."
            : "Plugin disabled by explicit local override.",
        ],
      };
    }

    if (explicitlyEnabled) {
      return {
        ...record,
        state: "enabled",
        enabled: true,
        explicitly_enabled: true,
        explicitly_disabled: false,
        selection_reason: "explicit_enable",
        selection_notes: ["Plugin enabled by explicit local override."],
      };
    }

    return {
      ...record,
      state: record.profile_included ? "enabled" : "disabled",
      enabled: record.profile_included,
      explicitly_enabled: false,
      explicitly_disabled: false,
      selection_reason: "profile",
      selection_notes: [
        record.profile_included
          ? `Plugin included by profile ${record.profile_name}.`
          : `Plugin excluded by profile ${record.profile_name}.`,
      ],
    };
  });
}
