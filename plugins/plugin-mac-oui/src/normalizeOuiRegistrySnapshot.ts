import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  parseOuiRegistrySnapshots,
  type OuiRegistrySnapshotEntry,
  type ParseOuiRegistrySnapshotsOutput,
} from "./parseOuiRegistrySnapshots.js";

export interface NormalizedOuiRegistryRecord {
  readonly normalized_oui: string;
  readonly assignment_id: string;
  readonly organization: string;
  readonly organization_variants: readonly string[];
  readonly source_lines: readonly number[];
  readonly entry_count: number;
  readonly conflict: boolean;
}

export interface NormalizeOuiRegistrySnapshotOutput {
  readonly artifact: {
    readonly id: "artifact_normalized_oui_registry_snapshot";
    readonly type: "normalized_oui_registry_snapshot";
  };
  readonly observed: {
    readonly input_source_type: "raw_text" | "oui_registry_snapshot";
    readonly parsed_entry_count: number;
    readonly normalized_record_count: number;
    readonly duplicate_assignment_count: number;
    readonly conflicting_record_count: number;
    readonly organization_count: number;
  };
  readonly records: readonly NormalizedOuiRegistryRecord[];
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface OuiRegistrySnapshotInput {
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly observed?: unknown;
  readonly warnings?: unknown;
  readonly limitations?: unknown;
}

function assertString(input: string): void {
  if (typeof input !== "string") {
    throw new Error("normalize_oui_registry_snapshot input must be a string");
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error("normalize_oui_registry_snapshot input must not be empty");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unwrapRunResult(value: unknown): unknown {
  if (!isRecord(value) || !("output" in value)) {
    return value;
  }

  return value.output;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((entry): entry is string => typeof entry === "string");
}

function normalizeOrganizationKey(value: string): string {
  return value.trim().replace(/\s+/g, " ").toLowerCase();
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((left, right) => left.localeCompare(right));
}

function parseSnapshotJson(input: string): ParseOuiRegistrySnapshotsOutput | null {
  const trimmed = input.trim();
  if (!trimmed.startsWith("{")) {
    return null;
  }

  try {
    const parsed = unwrapRunResult(JSON.parse(trimmed));
    if (!isRecord(parsed)) {
      return null;
    }

    const candidate = parsed as OuiRegistrySnapshotInput;
    if (candidate.artifact?.type !== "oui_registry_snapshot") {
      return null;
    }

    return candidate as ParseOuiRegistrySnapshotsOutput;
  } catch {
    return null;
  }
}

function entriesFromSnapshot(snapshot: ParseOuiRegistrySnapshotsOutput): readonly OuiRegistrySnapshotEntry[] {
  const observed = isRecord(snapshot.observed) ? snapshot.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is OuiRegistrySnapshotEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return (
      typeof entry.normalized_oui === "string" &&
      typeof entry.assignment_id === "string" &&
      typeof entry.organization === "string" &&
      typeof entry.line === "number"
    );
  });
}

function normalizeRecords(entries: readonly OuiRegistrySnapshotEntry[]): NormalizedOuiRegistryRecord[] {
  const byOui = new Map<string, OuiRegistrySnapshotEntry[]>();

  for (const entry of entries) {
    const current = byOui.get(entry.normalized_oui) ?? [];
    current.push(entry);
    byOui.set(entry.normalized_oui, current);
  }

  return [...byOui.entries()]
    .map(([normalizedOui, group]) => {
      const variantsByKey = new Map<string, string>();
      for (const entry of group) {
        const key = normalizeOrganizationKey(entry.organization);
        if (!variantsByKey.has(key)) {
          variantsByKey.set(key, entry.organization);
        }
      }

      const organizationVariants = uniqueSorted([...variantsByKey.values()]);
      const firstEntry = group.sort((left, right) => left.line - right.line)[0];

      return {
        normalized_oui: normalizedOui,
        assignment_id: firstEntry.assignment_id,
        organization: firstEntry.organization,
        organization_variants: organizationVariants,
        source_lines: group.map((entry) => entry.line).sort((left, right) => left - right),
        entry_count: group.length,
        conflict: organizationVariants.length > 1,
      };
    })
    .sort((left, right) => left.normalized_oui.localeCompare(right.normalized_oui));
}

export function normalizeOuiRegistrySnapshot(input: string): NormalizeOuiRegistrySnapshotOutput {
  assertString(input);

  const parsedSnapshot = parseSnapshotJson(input);
  const inputSourceType = parsedSnapshot === null ? "raw_text" : "oui_registry_snapshot";
  const snapshot = parsedSnapshot ?? parseOuiRegistrySnapshots(input);
  const entries = entriesFromSnapshot(snapshot);

  if (entries.length === 0) {
    throw new Error("normalize_oui_registry_snapshot input did not contain any OUI registry entries");
  }

  const records = normalizeRecords(entries);
  const duplicateAssignmentCount = records.reduce(
    (count, record) => count + (record.entry_count > 1 ? record.entry_count - 1 : 0),
    0
  );
  const conflictingRecords = records.filter((record) => record.conflict);
  const organizations = new Set(records.map((record) => normalizeOrganizationKey(record.organization)));
  const warnings = [
    ...stringArray(snapshot.warnings),
    ...conflictingRecords.map(
      (record) => `OUI ${record.normalized_oui} has conflicting organization variants in the normalized registry.`
    ),
  ];

  return {
    artifact: {
      id: "artifact_normalized_oui_registry_snapshot",
      type: "normalized_oui_registry_snapshot",
    },
    observed: {
      input_source_type: inputSourceType,
      parsed_entry_count: entries.length,
      normalized_record_count: records.length,
      duplicate_assignment_count: duplicateAssignmentCount,
      conflicting_record_count: conflictingRecords.length,
      organization_count: organizations.size,
    },
    records,
    limitations: [
      "normalize_oui_registry_snapshot deduplicates local 24-bit OUI registry rows only; it does not query or verify current registry data.",
      "normalize_oui_registry_snapshot preserves conflicting organization variants instead of choosing an authoritative vendor.",
      "Presence in output does not imply current ownership, device identity, asset inventory, or policy violation.",
    ],
    warnings,
  };
}

export const normalizeOuiRegistrySnapshotSkill: Skill<string, NormalizeOuiRegistrySnapshotOutput> = {
  metadata: {
    name: "normalize_oui_registry_snapshot",
    version: "0.1.0",
    category: "transform",
    description:
      "Normalize parsed or raw local 24-bit OUI registry snapshots into deduplicated records for later local lookup.",
    execution: {
      mode: "local_only",
      network_access: "none",
      deterministic: true,
    },
    permissions: localOnlyPermissions,
    exposure: {
      surfaces: ["cli", "api", "web", "mcp"],
      default_exposure: "enabled",
      hosted_default: "allowlist_only",
      requires_authentication: true,
      rate_limit_recommended: true,
      audit_required: true,
      max_input_mb: 1,
      risk: "low",
      rationale: [
        "Transforms attacker-controlled OUI registry snapshot text or parsed output into deduplicated local records.",
        "Does not perform vendor lookup, network access, persistence, external binary execution, or scoring.",
        "Hosted exposure remains allowlist-only because local registry snapshots can disclose detection policy or internal enrichment data.",
      ],
    },
  },

  run(input: string) {
    return normalizeOuiRegistrySnapshot(input);
  },
};
