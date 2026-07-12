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

export type PluginConfiguredState = "profile" | "enabled" | "disabled";
export type PluginInvocationOverride =
  | "none"
  | "enable"
  | "disable"
  | "disable_wins";
export type PluginSelectionReason =
  | "profile"
  | "configured_enable"
  | "configured_disable"
  | "explicit_enable"
  | "explicit_disable"
  | "invalid";
export type PluginStatusSource =
  | `profile:${string}`
  | "local-config"
  | "command-line"
  | "invalid";

export interface LocalPluginSelectionOptions {
  readonly configured_enable_plugins?: readonly string[];
  readonly configured_disable_plugins?: readonly string[];
  readonly enable_plugins?: readonly string[];
  readonly disable_plugins?: readonly string[];
  readonly max_overrides?: number;
}

export interface ResolvedWorkspacePluginRecord
  extends ProfiledWorkspacePluginDiscoveryRecord {
  readonly state: PluginState;
  readonly enabled: boolean;
  readonly configured_enabled: boolean;
  readonly configured_disabled: boolean;
  readonly configured_state: PluginConfiguredState;
  readonly explicitly_enabled: boolean;
  readonly explicitly_disabled: boolean;
  readonly invocation_override: PluginInvocationOverride;
  readonly selection_reason: PluginSelectionReason;
  readonly status_source: PluginStatusSource;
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

function configuredState(
  configuredEnabled: boolean,
  configuredDisabled: boolean,
): PluginConfiguredState {
  if (configuredDisabled) {
    return "disabled";
  }

  if (configuredEnabled) {
    return "enabled";
  }

  return "profile";
}

function invocationOverride(
  explicitlyEnabled: boolean,
  explicitlyDisabled: boolean,
): PluginInvocationOverride {
  if (explicitlyEnabled && explicitlyDisabled) {
    return "disable_wins";
  }

  if (explicitlyDisabled) {
    return "disable";
  }

  if (explicitlyEnabled) {
    return "enable";
  }

  return "none";
}

export function resolveLocalPluginSelection(
  records: readonly ProfiledWorkspacePluginDiscoveryRecord[],
  options: LocalPluginSelectionOptions = {},
): readonly ResolvedWorkspacePluginRecord[] {
  const maxOverrides = options.max_overrides ?? DEFAULT_MAX_PLUGIN_OVERRIDES;
  assertPositiveSafeInteger(maxOverrides, "max_overrides");

  const knownPlugins = new Set(records.map(pluginIdentity));
  const configuredEnabledOverrides = validateOverrideNames(
    options.configured_enable_plugins ?? [],
    "configured_enable_plugins",
    knownPlugins,
    maxOverrides,
  );
  const configuredDisabledOverrides = validateOverrideNames(
    options.configured_disable_plugins ?? [],
    "configured_disable_plugins",
    knownPlugins,
    maxOverrides,
  );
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
    const configuredEnabled = configuredEnabledOverrides.has(name);
    const configuredDisabled = configuredDisabledOverrides.has(name);
    const explicitlyEnabled = enabledOverrides.has(name);
    const explicitlyDisabled = disabledOverrides.has(name);
    const resolvedConfiguredState = configuredState(
      configuredEnabled,
      configuredDisabled,
    );
    const resolvedInvocationOverride = invocationOverride(
      explicitlyEnabled,
      explicitlyDisabled,
    );
    const sharedState = {
      configured_enabled: configuredEnabled,
      configured_disabled: configuredDisabled,
      configured_state: resolvedConfiguredState,
      explicitly_enabled: explicitlyEnabled,
      explicitly_disabled: explicitlyDisabled,
      invocation_override: resolvedInvocationOverride,
    } as const;

    if (!record.valid) {
      return {
        ...record,
        ...sharedState,
        state:
          record.manifest === undefined
            ? "missing_or_invalid_manifest"
            : "invalid",
        enabled: false,
        selection_reason: "invalid",
        status_source: "invalid",
        selection_notes: [...record.errors],
      };
    }

    if (explicitlyDisabled) {
      return {
        ...record,
        ...sharedState,
        state: "disabled",
        enabled: false,
        selection_reason: "explicit_disable",
        status_source: "command-line",
        selection_notes: [
          explicitlyEnabled
            ? "Invocation disable overrides invocation enable."
            : "Plugin disabled by invocation override.",
        ],
      };
    }

    if (explicitlyEnabled) {
      return {
        ...record,
        ...sharedState,
        state: "enabled",
        enabled: true,
        selection_reason: "explicit_enable",
        status_source: "command-line",
        selection_notes: ["Plugin enabled by invocation override."],
      };
    }

    if (configuredDisabled) {
      return {
        ...record,
        ...sharedState,
        state: "disabled",
        enabled: false,
        selection_reason: "configured_disable",
        status_source: "local-config",
        selection_notes: configuredEnabled
          ? ["Persisted disable overrides persisted enable."]
          : ["Plugin disabled by persisted local configuration."],
      };
    }

    if (configuredEnabled) {
      return {
        ...record,
        ...sharedState,
        state: "enabled",
        enabled: true,
        selection_reason: "configured_enable",
        status_source: "local-config",
        selection_notes: ["Plugin enabled by persisted local configuration."],
      };
    }

    return {
      ...record,
      ...sharedState,
      state: record.profile_included ? "enabled" : "disabled",
      enabled: record.profile_included,
      selection_reason: "profile",
      status_source: `profile:${record.profile_name}`,
      selection_notes: [
        record.profile_included
          ? `Plugin included by profile ${record.profile_name}.`
          : `Plugin excluded by profile ${record.profile_name}.`,
      ],
    };
  });
}
