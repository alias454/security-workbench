import type { SkillCategory, SkillPermissions } from "./index.js";
import type { DiscoveryMetadata } from "./discovery.js";
import type { ExposureDefault, ToolSurface } from "./exposure.js";

export const pluginManifestVersionValues = ["1"] as const;
export type PluginManifestVersion = (typeof pluginManifestVersionValues)[number];

export const pluginTrustTierValues = [
  "official",
  "workspace",
  "local",
  "third_party",
  "unreviewed",
] as const;
export type PluginTrustTier = (typeof pluginTrustTierValues)[number];

export const pluginQualityLabelValues = [
  "stable",
  "beta",
  "experimental",
  "deprecated",
] as const;
export type PluginQualityLabel = (typeof pluginQualityLabelValues)[number];

export const pluginStateValues = [
  "enabled",
  "disabled",
  "invalid",
  "blocked_by_policy",
  "missing_or_invalid_manifest",
] as const;
export type PluginState = (typeof pluginStateValues)[number];

export const pluginCapabilityModeValues = [
  "local",
  "network-direct",
  "provider",
  "active",
  "filesystem-read",
  "filesystem-write",
  "external-binary",
  "persistence",
  "explicit-opt-in",
] as const;
export type PluginCapabilityMode = (typeof pluginCapabilityModeValues)[number];

const manifestSkillCategoryValues = [
  "transform",
  "parser",
  "reviewer",
  "enrichment",
  "scoring",
  "output",
] as const satisfies readonly SkillCategory[];

export interface PluginManifestSkillDeclaration {
  readonly name: string;
  readonly category: SkillCategory;
  readonly description: string;
  readonly entrypoint: string;
  readonly discovery?: DiscoveryMetadata;
}

export interface PluginManifestWorkflowDeclaration {
  readonly name: string;
  readonly description: string;
  readonly entrypoint: string;
  readonly discovery?: DiscoveryMetadata;
}

export interface PluginManifestExposureDeclaration {
  readonly surfaces: readonly ToolSurface[];
  readonly default_exposure: ExposureDefault;
  readonly hosted_default: ExposureDefault;
  readonly notes: readonly string[];
}

export interface PluginManifest {
  readonly manifest_version: PluginManifestVersion;
  readonly name: string;
  readonly package_name: string;
  readonly version: string;
  readonly description: string;
  readonly entrypoint: string;
  readonly trust_tier: PluginTrustTier;
  readonly quality_label: PluginQualityLabel;
  readonly capability_modes: readonly PluginCapabilityMode[];
  readonly permissions: SkillPermissions;
  readonly exposure: PluginManifestExposureDeclaration;
  readonly skills: readonly PluginManifestSkillDeclaration[];
  readonly workflows?: readonly PluginManifestWorkflowDeclaration[];
  readonly docs?: string;
  readonly owned_paths?: readonly string[];
  readonly dependencies?: readonly string[];
}

export interface PluginManifestValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

export interface DuplicatePluginSkillName {
  readonly name: string;
  readonly plugins: readonly string[];
}

function hasUnsafePathSegment(value: string): boolean {
  return value.split("/").some((segment) => segment.length === 0 || segment === "." || segment === "..");
}

function isRelativeEntrypointPath(value: string): boolean {
  return (
    isNonEmptyString(value) &&
    value.endsWith(".js") &&
    !URL.canParse(value) &&
    !value.includes(":") &&
    !value.startsWith("/") &&
    !value.startsWith("~") &&
    !value.includes("\\") &&
    !hasUnsafePathSegment(value)
  );
}

function isEntrypointExportName(value: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(value);
}

function validateEntrypointPath(errors: string[], value: string, path: string): void {
  if (!isRelativeEntrypointPath(value)) {
    errors.push(`${path} must be a relative JavaScript entrypoint path without traversal.`);
  }
}

function validateEntrypointExport(errors: string[], value: string, path: string): void {
  if (!isEntrypointExportName(value)) {
    errors.push(`${path} must be an exported symbol name.`);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

function isOneOf<T extends readonly string[]>(values: T, value: unknown): value is T[number] {
  return typeof value === "string" && values.includes(value);
}

export function isPluginManifestVersion(value: unknown): value is PluginManifestVersion {
  return isOneOf(pluginManifestVersionValues, value);
}

export function isPluginTrustTier(value: unknown): value is PluginTrustTier {
  return isOneOf(pluginTrustTierValues, value);
}

export function isPluginQualityLabel(value: unknown): value is PluginQualityLabel {
  return isOneOf(pluginQualityLabelValues, value);
}

export function isPluginState(value: unknown): value is PluginState {
  return isOneOf(pluginStateValues, value);
}

export function isPluginCapabilityMode(value: unknown): value is PluginCapabilityMode {
  return isOneOf(pluginCapabilityModeValues, value);
}

function isManifestSkillCategory(value: unknown): value is SkillCategory {
  return isOneOf(manifestSkillCategoryValues, value);
}

function validateStringArrayField(
  errors: string[],
  value: unknown,
  path: string,
  options: { required?: boolean; nonEmpty?: boolean } = {},
): void {
  if (value === undefined) {
    if (options.required) {
      errors.push(`${path} must be an array of strings.`);
    }
    return;
  }

  if (!isStringArray(value)) {
    errors.push(`${path} must be an array of strings.`);
    return;
  }

  if (options.nonEmpty && value.length === 0) {
    errors.push(`${path} must not be empty.`);
  }
}


function validateDiscoveryMetadata(errors: string[], value: unknown, path: string): void {
  if (value === undefined) {
    return;
  }

  if (!isRecord(value)) {
    errors.push(`${path} must be an object when provided.`);
    return;
  }

  for (const field of ["summary", "about"] as const) {
    if (value[field] !== undefined && typeof value[field] !== "string") {
      errors.push(`${path}.${field} must be a string when provided.`);
    }
  }

  for (const field of ["use_cases", "limits"] as const) {
    if (value[field] !== undefined && !isStringArray(value[field])) {
      errors.push(`${path}.${field} must be an array of strings when provided.`);
    }
  }
}

function validatePermissions(errors: string[], value: unknown): void {
  if (!isRecord(value)) {
    errors.push("Plugin permissions must be an object.");
    return;
  }

  if (!isOneOf(["none", "optional", "required"] as const, value.network)) {
    errors.push("Plugin permissions.network must be one of: none, optional, required.");
  }

  if (!isOneOf(["none", "read_input_only", "read_write"] as const, value.filesystem)) {
    errors.push("Plugin permissions.filesystem must be one of: none, read_input_only, read_write.");
  }

  validateStringArrayField(errors, value.sends, "Plugin permissions.sends", { required: true });

  if (typeof value.persists !== "boolean") {
    errors.push("Plugin permissions.persists must be a boolean.");
  }

  if (typeof value.runs_external_binaries !== "boolean") {
    errors.push("Plugin permissions.runs_external_binaries must be a boolean.");
  }
}

function validateExposure(errors: string[], value: unknown): void {
  if (!isRecord(value)) {
    errors.push("Plugin exposure must be an object.");
    return;
  }

  const surfaces = value.surfaces;
  if (!Array.isArray(surfaces) || surfaces.length === 0) {
    errors.push("Plugin exposure.surfaces must be a non-empty array.");
  } else {
    surfaces.forEach((surface, index) => {
      if (!isOneOf(["cli", "api", "web", "mcp"] as const, surface)) {
        errors.push(`Plugin exposure.surfaces[${index}] must be one of: cli, api, web, mcp.`);
      }
    });
  }

  if (!isOneOf(["enabled", "disabled", "allowlist_only"] as const, value.default_exposure)) {
    errors.push("Plugin exposure.default_exposure must be one of: enabled, disabled, allowlist_only.");
  }

  if (!isOneOf(["enabled", "disabled", "allowlist_only"] as const, value.hosted_default)) {
    errors.push("Plugin exposure.hosted_default must be one of: enabled, disabled, allowlist_only.");
  }

  validateStringArrayField(errors, value.notes, "Plugin exposure.notes", { required: true });
}

function validateSkillDeclarations(errors: string[], value: unknown): void {
  if (!Array.isArray(value) || value.length === 0) {
    errors.push("Plugin skills must be a non-empty array.");
    return;
  }

  value.forEach((skill, index) => {
    const path = `Plugin skills[${index}]`;
    if (!isRecord(skill)) {
      errors.push(`${path} must be an object.`);
      return;
    }

    if (!isNonEmptyString(skill.name)) {
      errors.push(`${path}.name must be a non-empty string.`);
    }

    if (!isManifestSkillCategory(skill.category)) {
      errors.push(`${path}.category must be a supported skill category.`);
    }

    if (!isNonEmptyString(skill.description)) {
      errors.push(`${path}.description must be a non-empty string.`);
    }

    if (!isNonEmptyString(skill.entrypoint)) {
      errors.push(`${path}.entrypoint must be a non-empty string.`);
    }

    validateDiscoveryMetadata(errors, skill.discovery, `${path}.discovery`);
  });
}

function validateWorkflowDeclarations(errors: string[], value: unknown): void {
  if (value === undefined) {
    return;
  }

  if (!Array.isArray(value)) {
    errors.push("Plugin workflows must be an array when provided.");
    return;
  }

  value.forEach((workflow, index) => {
    const path = `Plugin workflows[${index}]`;
    if (!isRecord(workflow)) {
      errors.push(`${path} must be an object.`);
      return;
    }

    if (!isNonEmptyString(workflow.name)) {
      errors.push(`${path}.name must be a non-empty string.`);
    }

    if (!isNonEmptyString(workflow.description)) {
      errors.push(`${path}.description must be a non-empty string.`);
    }

    if (!isNonEmptyString(workflow.entrypoint)) {
      errors.push(`${path}.entrypoint must be a non-empty string.`);
    }

    validateDiscoveryMetadata(errors, workflow.discovery, `${path}.discovery`);
  });
}

export function validatePluginManifest(manifest: unknown): PluginManifestValidationResult {
  const errors: string[] = [];

  if (!isRecord(manifest)) {
    return {
      valid: false,
      errors: ["Plugin manifest must be an object."],
    };
  }

  if (!isPluginManifestVersion(manifest.manifest_version)) {
    errors.push("Plugin manifest_version must be one of: 1.");
  }

  if (!isNonEmptyString(manifest.name)) {
    errors.push("Plugin name must be a non-empty string.");
  }

  if (!isNonEmptyString(manifest.package_name)) {
    errors.push("Plugin package_name must be a non-empty string.");
  }

  if (!isNonEmptyString(manifest.version)) {
    errors.push("Plugin version must be a non-empty string.");
  }

  if (!isNonEmptyString(manifest.description)) {
    errors.push("Plugin description must be a non-empty string.");
  }

  if (!isNonEmptyString(manifest.entrypoint)) {
    errors.push("Plugin entrypoint must be a non-empty string.");
  }

  if (!isPluginTrustTier(manifest.trust_tier)) {
    errors.push("Plugin trust_tier must be one of: official, workspace, local, third_party, unreviewed.");
  }

  if (!isPluginQualityLabel(manifest.quality_label)) {
    errors.push("Plugin quality_label must be one of: stable, beta, experimental, deprecated.");
  }

  if (!Array.isArray(manifest.capability_modes) || manifest.capability_modes.length === 0) {
    errors.push("Plugin capability_modes must be a non-empty array.");
  } else {
    manifest.capability_modes.forEach((mode, index) => {
      if (!isPluginCapabilityMode(mode)) {
        errors.push(`Plugin capability_modes[${index}] must be a supported capability mode.`);
      }
    });
  }

  validatePermissions(errors, manifest.permissions);
  validateExposure(errors, manifest.exposure);
  validateSkillDeclarations(errors, manifest.skills);
  validateWorkflowDeclarations(errors, manifest.workflows);
  validateStringArrayField(errors, manifest.owned_paths, "Plugin owned_paths");
  validateStringArrayField(errors, manifest.dependencies, "Plugin dependencies");

  if (manifest.docs !== undefined && !isNonEmptyString(manifest.docs)) {
    errors.push("Plugin docs must be a non-empty string when provided.");
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

export function assertValidPluginManifest(manifest: unknown): asserts manifest is PluginManifest {
  const result = validatePluginManifest(manifest);

  if (!result.valid) {
    throw new Error(result.errors.join("\n"));
  }
}


export function validatePluginManifestEntrypoints(manifest: unknown): PluginManifestValidationResult {
  const shape = validatePluginManifest(manifest);
  if (!shape.valid) {
    return shape;
  }

  const pluginManifest = manifest as PluginManifest;
  const errors: string[] = [];

  validateEntrypointPath(errors, pluginManifest.entrypoint, "Plugin entrypoint");

  pluginManifest.skills.forEach((skill, index) => {
    validateEntrypointExport(errors, skill.entrypoint, `Plugin skills[${index}].entrypoint`);
  });

  pluginManifest.workflows?.forEach((workflow, index) => {
    validateEntrypointExport(errors, workflow.entrypoint, `Plugin workflows[${index}].entrypoint`);
  });

  return {
    valid: errors.length === 0,
    errors,
  };
}

export function findDuplicatePluginSkillNames(
  manifests: readonly PluginManifest[],
): readonly DuplicatePluginSkillName[] {
  const ownersBySkill = new Map<string, Set<string>>();

  for (const manifest of manifests) {
    for (const skill of manifest.skills) {
      const owners = ownersBySkill.get(skill.name) ?? new Set<string>();
      owners.add(manifest.name);
      ownersBySkill.set(skill.name, owners);
    }
  }

  return [...ownersBySkill.entries()]
    .filter(([, owners]) => owners.size > 1)
    .map(([name, owners]) => ({
      name,
      plugins: [...owners].sort(),
    }))
    .sort((left, right) => left.name.localeCompare(right.name));
}

export function validateUniquePluginSkillNames(
  manifests: readonly PluginManifest[],
): PluginManifestValidationResult {
  const duplicates = findDuplicatePluginSkillNames(manifests);

  return {
    valid: duplicates.length === 0,
    errors: duplicates.map(
      (duplicate) => `Plugin skill ${duplicate.name} is declared by multiple plugins: ${duplicate.plugins.join(", ")}.`,
    ),
  };
}
