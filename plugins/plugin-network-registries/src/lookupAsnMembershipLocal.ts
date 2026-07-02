import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  normalizeNetworkRegistrySnapshot,
  type NormalizeNetworkRegistrySnapshotOutput,
  type NormalizedNetworkAsnRecord,
} from "./normalizeNetworkRegistrySnapshot.js";
import { parseAsnList, type AsnListEntry, type ParseAsnListOutput } from "./parseAsnList.js";

export interface AsnMembershipMatch {
  readonly normalized_asn: string;
  readonly asn_number: number;
  readonly source_types: readonly string[];
  readonly policy_actions: readonly string[];
  readonly policy_conflict: boolean;
  readonly origin_prefixes: readonly string[];
  readonly indicators: readonly string[];
  readonly observation_count: number;
  readonly entry_count: number;
  readonly source_entries: NormalizedNetworkAsnRecord["source_entries"];
}

export interface AsnMembershipResult {
  readonly line: number;
  readonly value: string;
  readonly normalized_asn: string;
  readonly asn_number: number;
  readonly matched: boolean;
  readonly match: AsnMembershipMatch | null;
  readonly note: string | null;
  readonly comment: string | null;
}

export interface LookupAsnMembershipLocalOutput {
  readonly artifact: {
    readonly id: "artifact_asn_membership_lookup";
    readonly type: "asn_membership_lookup";
  };
  readonly observed: {
    readonly candidate_source_type: string;
    readonly registry_source_type: string;
    readonly candidate_entry_count: number;
    readonly registry_asn_record_count: number;
    readonly matched_asn_count: number;
    readonly unmatched_asn_count: number;
    readonly allow_observed_match_count: number;
    readonly deny_observed_match_count: number;
    readonly policy_conflict_match_count: number;
    readonly matched_origin_prefix_count: number;
    readonly unmatched_asns: readonly string[];
  };
  readonly results: readonly AsnMembershipResult[];
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface LookupAsnMembershipLocalInput {
  readonly candidates?: unknown;
  readonly candidate_asns?: unknown;
  readonly asn_candidates?: unknown;
  readonly asns?: unknown;
  readonly values?: unknown;
  readonly registry?: unknown;
  readonly network_registry?: unknown;
  readonly network_registry_snapshot?: unknown;
  readonly registry_snapshot?: unknown;
  readonly output?: unknown;
}

interface ParserOutputCandidate {
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly observed?: unknown;
  readonly warnings?: unknown;
}

interface CandidateInput {
  readonly sourceType: string;
  readonly entries: readonly AsnListEntry[];
  readonly warnings: readonly string[];
}

interface RegistryInput {
  readonly sourceType: string;
  readonly snapshot: NormalizeNetworkRegistrySnapshotOutput;
}

function assertString(input: string): void {
  if (typeof input !== "string") {
    throw new Error("lookup_asn_membership_local input must be a string");
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error("lookup_asn_membership_local input must not be empty");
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

function parseJsonValue(input: string): unknown {
  try {
    return JSON.parse(input);
  } catch {
    throw new Error("lookup_asn_membership_local input must be a JSON object");
  }
}

function firstPresent(record: LookupAsnMembershipLocalInput, keys: readonly (keyof LookupAsnMembershipLocalInput)[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined) {
      return record[key];
    }
  }

  return undefined;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((entry): entry is string => typeof entry === "string");
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((left, right) => left.localeCompare(right));
}

function parserOutputType(value: unknown): unknown {
  const unwrapped = unwrapRunResult(value);
  if (!isRecord(unwrapped)) {
    return undefined;
  }

  const candidate = unwrapped as ParserOutputCandidate;
  return candidate.artifact?.type;
}

function stringifyArtifactValue(value: unknown, fieldName: string): string {
  if (typeof value === "string") {
    return value;
  }

  if (isRecord(value)) {
    return JSON.stringify(value);
  }

  throw new Error(`lookup_asn_membership_local ${fieldName} field must be a string or object`);
}

function entriesFromAsnList(value: ParseAsnListOutput): readonly AsnListEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is AsnListEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return typeof entry.line === "number" && typeof entry.normalized_asn === "string" && typeof entry.asn_number === "number";
  });
}

function parseCandidateInput(value: unknown): CandidateInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "asn_list") {
    const candidate = unwrapped as ParseAsnListOutput;
    const entries = entriesFromAsnList(candidate);
    if (entries.length === 0) {
      throw new Error("lookup_asn_membership_local candidate input did not contain any entries");
    }

    return { sourceType: "asn_list", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseAsnList(stringifyArtifactValue(value, "candidates"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function isNormalizedNetworkRegistrySnapshot(value: unknown): value is NormalizeNetworkRegistrySnapshotOutput {
  const unwrapped = unwrapRunResult(value);
  if (!isRecord(unwrapped)) {
    return false;
  }

  return isRecord(unwrapped.artifact) && unwrapped.artifact.type === "normalized_network_registry_snapshot";
}

function parseRegistryInput(value: unknown): RegistryInput {
  const unwrapped = unwrapRunResult(value);
  if (isNormalizedNetworkRegistrySnapshot(value)) {
    return { sourceType: "normalized_network_registry_snapshot", snapshot: unwrapped as NormalizeNetworkRegistrySnapshotOutput };
  }

  const snapshot = normalizeNetworkRegistrySnapshot(stringifyArtifactValue(value, "registry"));
  return { sourceType: "normalizer_input", snapshot };
}

function toMatch(record: NormalizedNetworkAsnRecord): AsnMembershipMatch {
  return {
    normalized_asn: record.normalized_asn,
    asn_number: record.asn_number,
    source_types: record.source_types,
    policy_actions: record.policy_actions,
    policy_conflict: record.policy_conflict,
    origin_prefixes: record.origin_prefixes,
    indicators: record.indicators,
    observation_count: record.observation_count,
    entry_count: record.entry_count,
    source_entries: record.source_entries,
  };
}

function membershipResult(entry: AsnListEntry, registryRecords: ReadonlyMap<string, NormalizedNetworkAsnRecord>): AsnMembershipResult {
  const match = registryRecords.get(entry.normalized_asn);
  return {
    line: entry.line,
    value: entry.value,
    normalized_asn: entry.normalized_asn,
    asn_number: entry.asn_number,
    matched: match !== undefined,
    match: match === undefined ? null : toMatch(match),
    note: entry.note,
    comment: entry.comment,
  };
}

export function lookupAsnMembershipLocal(input: string): LookupAsnMembershipLocalOutput {
  assertString(input);

  const parsedInput = parseJsonValue(input);
  const unwrapped = unwrapRunResult(parsedInput);
  if (!isRecord(unwrapped)) {
    throw new Error("lookup_asn_membership_local input must be a JSON object");
  }

  const lookupInput = unwrapped as LookupAsnMembershipLocalInput;
  const candidateValue = firstPresent(lookupInput, ["candidates", "candidate_asns", "asn_candidates", "asns", "values"]);
  const registryValue = firstPresent(lookupInput, ["registry", "network_registry", "network_registry_snapshot", "registry_snapshot"]);

  if (candidateValue === undefined) {
    throw new Error("lookup_asn_membership_local input must include candidate ASNs");
  }

  if (registryValue === undefined) {
    throw new Error("lookup_asn_membership_local input must include a local network registry snapshot");
  }

  const candidates = parseCandidateInput(candidateValue);
  const registry = parseRegistryInput(registryValue);
  const registryRecords = new Map(registry.snapshot.asn_records.map((record) => [record.normalized_asn, record]));
  const warnings = [...candidates.warnings, ...registry.snapshot.warnings];
  const results = candidates.entries.map((entry) => membershipResult(entry, registryRecords));
  const matchedResults = results.filter((result) => result.matched);
  const unmatchedResults = results.filter((result) => !result.matched);

  return {
    artifact: {
      id: "artifact_asn_membership_lookup",
      type: "asn_membership_lookup",
    },
    observed: {
      candidate_source_type: candidates.sourceType,
      registry_source_type: registry.sourceType,
      candidate_entry_count: candidates.entries.length,
      registry_asn_record_count: registryRecords.size,
      matched_asn_count: matchedResults.length,
      unmatched_asn_count: unmatchedResults.length,
      allow_observed_match_count: matchedResults.filter((result) => result.match?.policy_actions.includes("allow") ?? false).length,
      deny_observed_match_count: matchedResults.filter((result) => result.match?.policy_actions.includes("deny") ?? false).length,
      policy_conflict_match_count: matchedResults.filter((result) => result.match?.policy_conflict === true).length,
      matched_origin_prefix_count: uniqueSorted(matchedResults.flatMap((result) => result.match?.origin_prefixes ?? [])).length,
      unmatched_asns: unmatchedResults.map((result) => result.normalized_asn),
    },
    results,
    limitations: [
      "lookup_asn_membership_local compares candidate ASNs against user-provided local registry observations only.",
      "Allow and deny values are local policy observations, not enforcement truth or risk conclusions.",
      "Matches are local membership observations, not current ownership, routing, reputation, reachability, or maliciousness assertions.",
    ],
    warnings,
  };
}

export const lookupAsnMembershipLocalSkill: Skill<string, LookupAsnMembershipLocalOutput> = {
  metadata: {
    name: "lookup_asn_membership_local",
    version: "0.1.0",
    category: "transform",
    description:
      "Match candidate ASNs against a user-provided normalized local network registry snapshot without enrichment or policy conclusions.",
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
        "Matches attacker-controlled ASN text to user-provided local network registry records.",
        "Does not perform network access, persistence, external binary execution, live registry checks, reputation checks, or scoring.",
        "Hosted exposure remains allowlist-only because ASN lists and local registries can disclose sensitive infrastructure or detection policy.",
      ],
    },
  },

  run(input: string) {
    return lookupAsnMembershipLocal(input);
  },
};
