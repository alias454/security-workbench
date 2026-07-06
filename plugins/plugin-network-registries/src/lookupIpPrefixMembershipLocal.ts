import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  normalizeNetworkRegistrySnapshot,
  type NormalizeNetworkRegistrySnapshotOutput,
  type NormalizedNetworkPrefixRecord,
} from "./normalizeNetworkRegistrySnapshot.js";
import {
  parseIpPrefixList,
  type IpAddressVersion,
  type IpPrefixEntryKind,
  type IpPrefixListEntry,
  type ParseIpPrefixListOutput,
} from "./parseIpPrefixList.js";

export interface IpPrefixMembershipMatch {
  readonly normalized_prefix: string;
  readonly ip_version: IpAddressVersion;
  readonly prefix_length: number;
  readonly source_types: readonly string[];
  readonly origin_asns: readonly string[];
  readonly origin_asn_numbers: readonly number[];
  readonly origin_conflict: boolean;
  readonly entry_count: number;
  readonly source_entries: NormalizedNetworkPrefixRecord["source_entries"];
}

export interface IpPrefixMembershipResult {
  readonly line: number;
  readonly value: string;
  readonly normalized_value: string;
  readonly normalized_address: string;
  readonly ip_version: IpAddressVersion;
  readonly kind: IpPrefixEntryKind;
  readonly prefix_length: number;
  readonly matched: boolean;
  readonly match_count: number;
  readonly most_specific_match: IpPrefixMembershipMatch | null;
  readonly matches: readonly IpPrefixMembershipMatch[];
  readonly comment: string | null;
}

export interface LookupIpPrefixMembershipLocalOutput {
  readonly artifact: {
    readonly id: "artifact_ip_prefix_membership_lookup";
    readonly type: "ip_prefix_membership_lookup";
  };
  readonly observed: {
    readonly candidate_source_type: string;
    readonly registry_source_type: string;
    readonly candidate_entry_count: number;
    readonly candidate_host_address_count: number;
    readonly candidate_cidr_prefix_count: number;
    readonly registry_prefix_record_count: number;
    readonly matched_candidate_count: number;
    readonly unmatched_candidate_count: number;
    readonly candidates_with_multiple_matches_count: number;
    readonly candidates_with_origin_conflict_match_count: number;
    readonly matched_origin_asns: readonly string[];
    readonly unmatched_values: readonly string[];
  };
  readonly results: readonly IpPrefixMembershipResult[];
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface LookupIpPrefixMembershipLocalInput {
  readonly candidates?: unknown;
  readonly candidate_ip_prefixes?: unknown;
  readonly ip_candidates?: unknown;
  readonly ip_addresses?: unknown;
  readonly ip_prefixes?: unknown;
  readonly prefixes?: unknown;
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
  readonly entries: readonly IpPrefixListEntry[];
  readonly warnings: readonly string[];
}

interface RegistryInput {
  readonly sourceType: string;
  readonly snapshot: NormalizeNetworkRegistrySnapshotOutput;
}

interface ParsedRange {
  readonly ipVersion: IpAddressVersion;
  readonly prefixLength: number;
  readonly start: bigint;
  readonly end: bigint;
}

interface RegistryRecordWithRange {
  readonly record: NormalizedNetworkPrefixRecord;
  readonly range: ParsedRange;
}

function assertString(input: string): void {
  if (typeof input !== "string") {
    throw new Error("lookup_ip_prefix_membership_local input must be a string");
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error("lookup_ip_prefix_membership_local input must not be empty");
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
    throw new Error("lookup_ip_prefix_membership_local input must be a JSON object");
  }
}

function firstPresent(record: LookupIpPrefixMembershipLocalInput, keys: readonly (keyof LookupIpPrefixMembershipLocalInput)[]): unknown {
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

  throw new Error(`lookup_ip_prefix_membership_local ${fieldName} field must be a string or object`);
}

function entriesFromIpPrefixList(value: ParseIpPrefixListOutput): readonly IpPrefixListEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is IpPrefixListEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return (
      typeof entry.line === "number" &&
      typeof entry.value === "string" &&
      typeof entry.normalized_address === "string" &&
      typeof entry.normalized_value === "string" &&
      (entry.ip_version === "ipv4" || entry.ip_version === "ipv6") &&
      (entry.kind === "host" || entry.kind === "cidr") &&
      (entry.prefix_length === null || typeof entry.prefix_length === "number")
    );
  });
}

function parseCandidateInput(value: unknown): CandidateInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "ip_prefix_list") {
    const candidate = unwrapped as ParseIpPrefixListOutput;
    const entries = entriesFromIpPrefixList(candidate);
    if (entries.length === 0) {
      throw new Error("lookup_ip_prefix_membership_local candidate input did not contain any entries");
    }

    return { sourceType: "ip_prefix_list", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseIpPrefixList(stringifyArtifactValue(value, "candidates"));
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

function parseIpv4ToBigInt(value: string): bigint | null {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return null;
  }

  let result = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }

    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      return null;
    }

    result = (result << 8n) + BigInt(octet);
  }

  return result;
}

function ipv4FromBigInt(value: bigint): string {
  return [24n, 16n, 8n, 0n]
    .map((shift) => Number((value >> shift) & 255n))
    .join(".");
}

function parseIpv6ToBigInt(value: string): bigint | null {
  const lower = value.toLowerCase();
  if (lower.length === 0 || lower.includes("%") || /\s/.test(lower)) {
    return null;
  }

  const doubleColonMatches = lower.match(/::/g) ?? [];
  if (doubleColonMatches.length > 1) {
    return null;
  }

  const [leftText = "", rightText = ""] = lower.split("::");
  const leftParts = leftText.length === 0 ? [] : leftText.split(":");
  const rightParts = rightText.length === 0 ? [] : rightText.split(":");
  const parts = doubleColonMatches.length === 1
    ? [...leftParts, ...Array(8 - leftParts.length - rightParts.length).fill("0"), ...rightParts]
    : leftParts;

  if (parts.length !== 8) {
    return null;
  }

  let result = 0n;
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return null;
    }

    result = (result << 16n) + BigInt(Number.parseInt(part, 16));
  }

  return result;
}

function ipv6FromBigInt(value: bigint): string {
  const parts: string[] = [];
  for (let index = 7; index >= 0; index -= 1) {
    const shift = BigInt(index * 16);
    parts.push(((value >> shift) & 0xffffn).toString(16));
  }

  return parts.join(":");
}

function addressToBigInt(address: string, ipVersion: IpAddressVersion): bigint | null {
  return ipVersion === "ipv4" ? parseIpv4ToBigInt(address) : parseIpv6ToBigInt(address);
}

function addressFromBigInt(value: bigint, ipVersion: IpAddressVersion): string {
  return ipVersion === "ipv4" ? ipv4FromBigInt(value) : ipv6FromBigInt(value);
}

function hostBits(ipVersion: IpAddressVersion): number {
  return ipVersion === "ipv4" ? 32 : 128;
}

function maxAddress(ipVersion: IpAddressVersion): bigint {
  return (1n << BigInt(hostBits(ipVersion))) - 1n;
}

function maskForPrefix(ipVersion: IpAddressVersion, prefixLength: number): bigint {
  const width = hostBits(ipVersion);
  if (prefixLength === 0) {
    return 0n;
  }

  return (maxAddress(ipVersion) << BigInt(width - prefixLength)) & maxAddress(ipVersion);
}

function rangeFromAddressPrefix(address: string, ipVersion: IpAddressVersion, prefixLength: number): ParsedRange | null {
  const parsed = addressToBigInt(address, ipVersion);
  if (parsed === null) {
    return null;
  }

  const mask = maskForPrefix(ipVersion, prefixLength);
  const start = parsed & mask;
  const hostMask = maxAddress(ipVersion) ^ mask;
  return { ipVersion, prefixLength, start, end: start + hostMask };
}

function splitPrefix(value: string): { address: string; prefixLength: number } | null {
  const [address, prefixLengthText] = value.split("/");
  if (address === undefined || prefixLengthText === undefined) {
    return null;
  }

  const prefixLength = Number(prefixLengthText);
  if (!Number.isInteger(prefixLength)) {
    return null;
  }

  return { address, prefixLength };
}

function candidateRange(entry: IpPrefixListEntry): ParsedRange | null {
  const prefixLength = entry.prefix_length ?? hostBits(entry.ip_version);
  return rangeFromAddressPrefix(entry.normalized_address, entry.ip_version, prefixLength);
}

function registryRange(record: NormalizedNetworkPrefixRecord): ParsedRange | null {
  const parsed = splitPrefix(record.normalized_prefix);
  if (parsed === null) {
    return null;
  }

  return rangeFromAddressPrefix(parsed.address, record.ip_version, parsed.prefixLength);
}

function containsRange(container: ParsedRange, candidate: ParsedRange): boolean {
  return container.ipVersion === candidate.ipVersion && container.start <= candidate.start && container.end >= candidate.end;
}

function normalizeRecordPrefix(record: NormalizedNetworkPrefixRecord): NormalizedNetworkPrefixRecord {
  const parsed = splitPrefix(record.normalized_prefix);
  if (parsed === null) {
    return record;
  }

  const range = rangeFromAddressPrefix(parsed.address, record.ip_version, parsed.prefixLength);
  if (range === null) {
    return record;
  }

  return {
    ...record,
    normalized_prefix: `${addressFromBigInt(range.start, record.ip_version)}/${parsed.prefixLength}`,
  };
}

function cloneMatch(match: IpPrefixMembershipMatch): IpPrefixMembershipMatch {
  return {
    ...match,
    source_types: [...match.source_types],
    origin_asns: [...match.origin_asns],
    origin_asn_numbers: [...match.origin_asn_numbers],
    source_entries: match.source_entries.map((sourceEntry) => ({ ...sourceEntry })),
  };
}

function toMatch(record: NormalizedNetworkPrefixRecord): IpPrefixMembershipMatch {
  const normalized = normalizeRecordPrefix(record);
  return {
    normalized_prefix: normalized.normalized_prefix,
    ip_version: normalized.ip_version,
    prefix_length: normalized.prefix_length,
    source_types: [...normalized.source_types],
    origin_asns: [...normalized.origin_asns],
    origin_asn_numbers: [...normalized.origin_asn_numbers],
    origin_conflict: normalized.origin_conflict,
    entry_count: normalized.entry_count,
    source_entries: normalized.source_entries.map((sourceEntry) => ({ ...sourceEntry })),
  };
}

function membershipResult(entry: IpPrefixListEntry, registryRecordsWithRange: readonly RegistryRecordWithRange[]): IpPrefixMembershipResult {
  const range = candidateRange(entry);
  const matches = range === null
    ? []
    : registryRecordsWithRange
        .filter(({ range: recordRange }) => containsRange(recordRange, range))
        .map(({ record }) => record)
        .sort((left, right) => right.prefix_length - left.prefix_length || left.normalized_prefix.localeCompare(right.normalized_prefix))
        .map(toMatch);

  return {
    line: entry.line,
    value: entry.value,
    normalized_value: entry.normalized_value,
    normalized_address: entry.normalized_address,
    ip_version: entry.ip_version,
    kind: entry.kind,
    prefix_length: entry.prefix_length ?? hostBits(entry.ip_version),
    matched: matches.length > 0,
    match_count: matches.length,
    most_specific_match: matches[0] === undefined ? null : cloneMatch(matches[0]),
    matches,
    comment: entry.comment,
  };
}

export function lookupIpPrefixMembershipLocal(input: string): LookupIpPrefixMembershipLocalOutput {
  assertString(input);

  const parsedInput = parseJsonValue(input);
  const unwrapped = unwrapRunResult(parsedInput);
  if (!isRecord(unwrapped)) {
    throw new Error("lookup_ip_prefix_membership_local input must be a JSON object");
  }

  const lookupInput = unwrapped as LookupIpPrefixMembershipLocalInput;
  const candidateValue = firstPresent(lookupInput, ["candidates", "candidate_ip_prefixes", "ip_candidates", "ip_addresses", "ip_prefixes", "prefixes", "values"]);
  const registryValue = firstPresent(lookupInput, ["registry", "network_registry", "network_registry_snapshot", "registry_snapshot"]);

  if (candidateValue === undefined) {
    throw new Error("lookup_ip_prefix_membership_local input must include candidate IP addresses or prefixes");
  }

  if (registryValue === undefined) {
    throw new Error("lookup_ip_prefix_membership_local input must include a local network registry snapshot");
  }

  const candidates = parseCandidateInput(candidateValue);
  const registry = parseRegistryInput(registryValue);
  const prefixRecords = registry.snapshot.prefix_records.map(normalizeRecordPrefix);
  const registryRecordsWithRange = prefixRecords
    .map((record): { record: NormalizedNetworkPrefixRecord; range: ParsedRange | null } => ({
      record,
      range: registryRange(record),
    }))
    .filter((item): item is RegistryRecordWithRange => item.range !== null);
  const warnings = [...candidates.warnings, ...registry.snapshot.warnings];
  const results = candidates.entries.map((entry) => membershipResult(entry, registryRecordsWithRange));
  const matchedResults = results.filter((result) => result.matched);
  const unmatchedResults = results.filter((result) => !result.matched);
  const matchedOriginAsns = uniqueSorted(matchedResults.flatMap((result) => result.matches.flatMap((match) => match.origin_asns)));

  return {
    artifact: {
      id: "artifact_ip_prefix_membership_lookup",
      type: "ip_prefix_membership_lookup",
    },
    observed: {
      candidate_source_type: candidates.sourceType,
      registry_source_type: registry.sourceType,
      candidate_entry_count: candidates.entries.length,
      candidate_host_address_count: candidates.entries.filter((entry) => entry.kind === "host").length,
      candidate_cidr_prefix_count: candidates.entries.filter((entry) => entry.kind === "cidr").length,
      registry_prefix_record_count: prefixRecords.length,
      matched_candidate_count: matchedResults.length,
      unmatched_candidate_count: unmatchedResults.length,
      candidates_with_multiple_matches_count: results.filter((result) => result.match_count > 1).length,
      candidates_with_origin_conflict_match_count: results.filter((result) => result.matches.some((match) => match.origin_conflict)).length,
      matched_origin_asns: matchedOriginAsns,
      unmatched_values: unmatchedResults.map((result) => result.normalized_value),
    },
    results,
    limitations: [
      "lookup_ip_prefix_membership_local compares candidate IP addresses and prefixes against user-provided local registry observations only.",
      "Matches are local membership observations, not current routing, ownership, reachability, reputation, or policy conclusions.",
      "Most-specific match selection is deterministic and based only on local normalized prefix records.",
      "IPv6 output may use expanded hextet formatting for comparison-derived values.",
    ],
    warnings,
  };
}

export const lookupIpPrefixMembershipLocalSkill: Skill<string, LookupIpPrefixMembershipLocalOutput> = {
  metadata: {
    name: "lookup_ip_prefix_membership_local",
    version: "0.1.0",
    category: "transform",
    description:
      "Match candidate IP addresses or prefixes against a user-provided normalized local network registry snapshot without enrichment or routing assertions.",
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
        "Matches attacker-controlled IP address or prefix text to user-provided local network registry records.",
        "Does not perform network access, persistence, external binary execution, live registry checks, reputation checks, or scoring.",
        "Hosted exposure remains allowlist-only because IP lists and local registries can disclose sensitive infrastructure or detection policy.",
      ],
    },
  },

  run(input: string) {
    return lookupIpPrefixMembershipLocal(input);
  },
};
