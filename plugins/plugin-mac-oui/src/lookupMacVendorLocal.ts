import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  parseMacAddressLists,
  type MacAddressListEntry,
  type ParseMacAddressListsOutput,
} from "./parseMacAddressLists.js";
import {
  normalizeOuiRegistrySnapshot,
  type NormalizedOuiRegistryRecord,
  type NormalizeOuiRegistrySnapshotOutput,
} from "./normalizeOuiRegistrySnapshot.js";
import type { ParseOuiRegistrySnapshotsOutput } from "./parseOuiRegistrySnapshots.js";

export type MacVendorLookupInputSourceType = "raw_text" | "mac_address_list";
export type OuiRegistryLookupInputSourceType = "raw_text" | "oui_registry_snapshot" | "normalized_oui_registry_snapshot";
export type MacVendorLookupStatus = "matched" | "unmatched";

export interface MacVendorLookupResult {
  readonly line: number;
  readonly value: string;
  readonly normalized_mac: string;
  readonly normalized_oui: string;
  readonly note: string | null;
  readonly comment: string | null;
  readonly status: MacVendorLookupStatus;
  readonly organization: string | null;
  readonly organization_variants: readonly string[];
  readonly registry_source_lines: readonly number[];
  readonly registry_entry_count: number;
  readonly registry_conflict: boolean;
}

export interface LookupMacVendorLocalOutput {
  readonly artifact: {
    readonly id: "artifact_mac_vendor_lookup";
    readonly type: "mac_vendor_lookup";
  };
  readonly observed: {
    readonly mac_address_source_type: MacVendorLookupInputSourceType;
    readonly oui_registry_source_type: OuiRegistryLookupInputSourceType;
    readonly mac_entry_count: number;
    readonly unique_mac_count: number;
    readonly unique_oui_count: number;
    readonly registry_record_count: number;
    readonly matched_mac_count: number;
    readonly unmatched_mac_count: number;
    readonly conflicted_match_count: number;
    readonly matched_oui_count: number;
    readonly unmatched_ouis: readonly string[];
    readonly duplicate_mac_count: number;
    readonly results: readonly MacVendorLookupResult[];
  };
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface LookupMacVendorLocalInput {
  readonly mac_addresses?: unknown;
  readonly mac_address_list?: unknown;
  readonly macs?: unknown;
  readonly oui_registry?: unknown;
  readonly oui_registry_snapshot?: unknown;
  readonly normalized_oui_registry_snapshot?: unknown;
  readonly registry?: unknown;
}

interface MacAddressListInputCandidate {
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly observed?: unknown;
  readonly warnings?: unknown;
}

interface NormalizedRegistryInputCandidate {
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly records?: unknown;
  readonly warnings?: unknown;
}

function assertString(input: string): void {
  if (typeof input !== "string") {
    throw new Error("lookup_mac_vendor_local input must be a string");
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error("lookup_mac_vendor_local input must not be empty");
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

function parseJsonValue(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    throw new Error("lookup_mac_vendor_local input must be a JSON object with mac_addresses and oui_registry fields");
  }
}

function firstPresent(input: LookupMacVendorLocalInput, keys: readonly (keyof LookupMacVendorLocalInput)[]): unknown {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(input, key)) {
      return input[key];
    }
  }

  return undefined;
}

function stringifyArtifactValue(value: unknown, fieldName: string): string {
  if (typeof value === "string") {
    return value;
  }

  if (isRecord(value)) {
    return JSON.stringify(value);
  }

  throw new Error(`lookup_mac_vendor_local ${fieldName} field must be a string or object`);
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((entry): entry is string => typeof entry === "string");
}

function entriesFromMacAddressList(value: ParseMacAddressListsOutput): readonly MacAddressListEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is MacAddressListEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return (
      typeof entry.line === "number" &&
      typeof entry.value === "string" &&
      typeof entry.normalized_mac === "string" &&
      typeof entry.normalized_oui === "string"
    );
  });
}

function recordsFromNormalizedRegistry(
  value: NormalizeOuiRegistrySnapshotOutput
): readonly NormalizedOuiRegistryRecord[] {
  if (!Array.isArray(value.records)) {
    return [];
  }

  return value.records.filter((record): record is NormalizedOuiRegistryRecord => {
    if (!isRecord(record)) {
      return false;
    }

    return (
      typeof record.normalized_oui === "string" &&
      typeof record.assignment_id === "string" &&
      typeof record.organization === "string" &&
      Array.isArray(record.organization_variants) &&
      typeof record.entry_count === "number" &&
      typeof record.conflict === "boolean"
    );
  });
}

function parseMacInput(value: unknown): {
  readonly sourceType: MacVendorLookupInputSourceType;
  readonly entries: readonly MacAddressListEntry[];
  readonly warnings: readonly string[];
} {
  const unwrapped = unwrapRunResult(value);

  if (isRecord(unwrapped)) {
    const candidate = unwrapped as MacAddressListInputCandidate;
    if (candidate.artifact?.type === "mac_address_list") {
      const entries = entriesFromMacAddressList(candidate as ParseMacAddressListsOutput);
      if (entries.length === 0) {
        throw new Error("lookup_mac_vendor_local mac address list input did not contain any entries");
      }

      return {
        sourceType: "mac_address_list",
        entries,
        warnings: stringArray(candidate.warnings),
      };
    }
  }

  const parsed = parseMacAddressLists(stringifyArtifactValue(value, "mac_addresses"));
  return {
    sourceType: "raw_text",
    entries: parsed.observed.entries,
    warnings: parsed.warnings,
  };
}

function parseRegistryInput(value: unknown): {
  readonly sourceType: OuiRegistryLookupInputSourceType;
  readonly records: readonly NormalizedOuiRegistryRecord[];
  readonly warnings: readonly string[];
} {
  const unwrapped = unwrapRunResult(value);

  if (isRecord(unwrapped)) {
    const candidate = unwrapped as NormalizedRegistryInputCandidate;
    if (candidate.artifact?.type === "normalized_oui_registry_snapshot") {
      const records = recordsFromNormalizedRegistry(candidate as NormalizeOuiRegistrySnapshotOutput);
      if (records.length === 0) {
        throw new Error("lookup_mac_vendor_local normalized OUI registry input did not contain any records");
      }

      return {
        sourceType: "normalized_oui_registry_snapshot",
        records,
        warnings: stringArray(candidate.warnings),
      };
    }

    if (candidate.artifact?.type === "oui_registry_snapshot") {
      const normalized = normalizeOuiRegistrySnapshot(JSON.stringify(candidate as ParseOuiRegistrySnapshotsOutput));
      return {
        sourceType: "oui_registry_snapshot",
        records: normalized.records,
        warnings: normalized.warnings,
      };
    }
  }

  const normalized = normalizeOuiRegistrySnapshot(stringifyArtifactValue(value, "oui_registry"));
  return {
    sourceType: "raw_text",
    records: normalized.records,
    warnings: normalized.warnings,
  };
}

function duplicateMacCount(entries: readonly MacAddressListEntry[]): number {
  const counts = new Map<string, number>();
  for (const entry of entries) {
    counts.set(entry.normalized_mac, (counts.get(entry.normalized_mac) ?? 0) + 1);
  }

  return [...counts.values()].filter((count) => count > 1).length;
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((left, right) => left.localeCompare(right));
}

function sourceLines(record: NormalizedOuiRegistryRecord): readonly number[] {
  return Array.isArray(record.source_lines)
    ? record.source_lines.filter((entry): entry is number => typeof entry === "number")
    : [];
}

export function lookupMacVendorLocal(input: string): LookupMacVendorLocalOutput {
  assertString(input);

  const parsedInput = parseJsonValue(input);
  const unwrappedInput = unwrapRunResult(parsedInput);
  if (!isRecord(unwrappedInput)) {
    throw new Error("lookup_mac_vendor_local input must be a JSON object with mac_addresses and oui_registry fields");
  }

  const lookupInput = unwrappedInput as LookupMacVendorLocalInput;
  const macInput = firstPresent(lookupInput, ["mac_addresses", "mac_address_list", "macs"]);
  const registryInput = firstPresent(lookupInput, [
    "oui_registry",
    "oui_registry_snapshot",
    "normalized_oui_registry_snapshot",
    "registry",
  ]);

  if (macInput === undefined) {
    throw new Error("lookup_mac_vendor_local input is missing mac_addresses");
  }

  if (registryInput === undefined) {
    throw new Error("lookup_mac_vendor_local input is missing oui_registry");
  }

  const macs = parseMacInput(macInput);
  const registry = parseRegistryInput(registryInput);
  const registryByOui = new Map(registry.records.map((record) => [record.normalized_oui, record]));

  const results = macs.entries.map((entry): MacVendorLookupResult => {
    const registryRecord = registryByOui.get(entry.normalized_oui);
    if (!registryRecord) {
      return {
        line: entry.line,
        value: entry.value,
        normalized_mac: entry.normalized_mac,
        normalized_oui: entry.normalized_oui,
        note: entry.note,
        comment: entry.comment,
        status: "unmatched",
        organization: null,
        organization_variants: [],
        registry_source_lines: [],
        registry_entry_count: 0,
        registry_conflict: false,
      };
    }

    return {
      line: entry.line,
      value: entry.value,
      normalized_mac: entry.normalized_mac,
      normalized_oui: entry.normalized_oui,
      note: entry.note,
      comment: entry.comment,
      status: "matched",
      organization: registryRecord.organization,
      organization_variants: registryRecord.organization_variants,
      registry_source_lines: sourceLines(registryRecord),
      registry_entry_count: registryRecord.entry_count,
      registry_conflict: registryRecord.conflict,
    };
  });

  const matchedResults = results.filter((result) => result.status === "matched");
  const unmatchedResults = results.filter((result) => result.status === "unmatched");
  const conflictedMatches = matchedResults.filter((result) => result.registry_conflict);
  const unmatchedOuis = uniqueSorted(unmatchedResults.map((result) => result.normalized_oui));
  const warnings = [
    ...macs.warnings,
    ...registry.warnings,
    ...conflictedMatches.map(
      (result) => `MAC ${result.normalized_mac} matched OUI ${result.normalized_oui} with conflicting organization variants.`
    ),
    ...unmatchedOuis.map((oui) => `No local OUI registry record matched ${oui}.`),
  ];

  return {
    artifact: {
      id: "artifact_mac_vendor_lookup",
      type: "mac_vendor_lookup",
    },
    observed: {
      mac_address_source_type: macs.sourceType,
      oui_registry_source_type: registry.sourceType,
      mac_entry_count: macs.entries.length,
      unique_mac_count: new Set(macs.entries.map((entry) => entry.normalized_mac)).size,
      unique_oui_count: new Set(macs.entries.map((entry) => entry.normalized_oui)).size,
      registry_record_count: registry.records.length,
      matched_mac_count: matchedResults.length,
      unmatched_mac_count: unmatchedResults.length,
      conflicted_match_count: conflictedMatches.length,
      matched_oui_count: new Set(matchedResults.map((result) => result.normalized_oui)).size,
      unmatched_ouis: unmatchedOuis,
      duplicate_mac_count: duplicateMacCount(macs.entries),
      results,
    },
    limitations: [
      "lookup_mac_vendor_local matches parsed MAC OUIs against user-provided local OUI registry data only.",
      "lookup_mac_vendor_local does not verify current registry ownership, device identity, asset ownership, or policy status.",
      "Matched organization names are local registry observations, not authoritative vendor assertions.",
    ],
    warnings,
  };
}

export const lookupMacVendorLocalSkill: Skill<string, LookupMacVendorLocalOutput> = {
  metadata: {
    name: "lookup_mac_vendor_local",
    version: "0.1.0",
    category: "transform",
    description:
      "Match local MAC address observations to user-provided OUI registry records without network access or asset identity claims.",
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
      max_input_mb: 2,
      risk: "low",
      rationale: [
        "Matches attacker-controlled MAC address text to user-provided local OUI registry records.",
        "Does not perform network access, persistence, external binary execution, live registry checks, asset lookup, or scoring.",
        "Hosted exposure remains allowlist-only because MAC lists and local registries can disclose internal device inventory or detection policy.",
      ],
    },
  },

  run(input: string) {
    return lookupMacVendorLocal(input);
  },
};
