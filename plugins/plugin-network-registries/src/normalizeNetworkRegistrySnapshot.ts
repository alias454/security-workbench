import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  parseIpPrefixList,
  type IpAddressVersion,
  type IpPrefixListEntry,
  type ParseIpPrefixListOutput,
} from "./parseIpPrefixList.js";
import {
  parseAsnList,
  type AsnListEntry,
  type ParseAsnListOutput,
} from "./parseAsnList.js";
import {
  parseAsnAllowDenyList,
  type AsnAllowDenyEntry,
  type AsnPolicyAction,
  type ParseAsnAllowDenyListOutput,
} from "./parseAsnAllowDenyList.js";
import {
  parseAsnObservations,
  type AsnObservationEntry,
  type ParseAsnObservationsOutput,
} from "./parseAsnObservations.js";
import {
  parseBgpPrefixTable,
  type BgpPrefixTableEntry,
  type ParseBgpPrefixTableOutput,
} from "./parseBgpPrefixTable.js";

export type NetworkRegistryInputSourceType =
  | "raw_text"
  | "ip_prefix_list"
  | "asn_list"
  | "asn_allow_deny_list"
  | "asn_observations"
  | "bgp_prefix_table";

export type NetworkRegistryPrefixSourceType = "ip_prefix_list" | "bgp_prefix_table";
export type NetworkRegistryAsnSourceType = "asn_list" | "asn_allow_deny_list" | "asn_observations" | "bgp_prefix_table";

export interface NetworkRegistryPrefixSourceEntry {
  readonly source_type: NetworkRegistryPrefixSourceType;
  readonly line: number;
  readonly value: string;
  readonly comment: string | null;
  readonly origin_asn: string | null;
}

export interface NormalizedNetworkPrefixRecord {
  readonly normalized_prefix: string;
  readonly ip_version: IpAddressVersion;
  readonly prefix_length: number;
  readonly source_types: readonly NetworkRegistryPrefixSourceType[];
  readonly source_entries: readonly NetworkRegistryPrefixSourceEntry[];
  readonly origin_asns: readonly string[];
  readonly origin_asn_numbers: readonly number[];
  readonly entry_count: number;
  readonly duplicate_count: number;
  readonly origin_conflict: boolean;
}

export interface NetworkRegistryAsnSourceEntry {
  readonly source_type: NetworkRegistryAsnSourceType;
  readonly line: number;
  readonly value: string;
  readonly action: AsnPolicyAction | null;
  readonly indicator: string | null;
  readonly origin_prefix: string | null;
  readonly comment: string | null;
}

export interface NormalizedNetworkAsnRecord {
  readonly normalized_asn: string;
  readonly asn_number: number;
  readonly source_types: readonly NetworkRegistryAsnSourceType[];
  readonly source_entries: readonly NetworkRegistryAsnSourceEntry[];
  readonly policy_actions: readonly AsnPolicyAction[];
  readonly policy_conflict: boolean;
  readonly origin_prefixes: readonly string[];
  readonly indicators: readonly string[];
  readonly observation_count: number;
  readonly entry_count: number;
}

export interface NormalizeNetworkRegistrySnapshotOutput {
  readonly artifact: {
    readonly id: "artifact_normalized_network_registry_snapshot";
    readonly type: "normalized_network_registry_snapshot";
  };
  readonly observed: {
    readonly input_source_types: Record<string, NetworkRegistryInputSourceType>;
    readonly parsed_ip_prefix_entry_count: number;
    readonly parsed_bgp_prefix_entry_count: number;
    readonly parsed_asn_entry_count: number;
    readonly parsed_asn_policy_entry_count: number;
    readonly parsed_asn_observation_count: number;
    readonly normalized_prefix_record_count: number;
    readonly normalized_asn_record_count: number;
    readonly ipv4_prefix_record_count: number;
    readonly ipv6_prefix_record_count: number;
    readonly duplicate_prefix_record_count: number;
    readonly prefix_origin_conflict_count: number;
    readonly asn_policy_conflict_count: number;
    readonly allow_asn_record_count: number;
    readonly deny_asn_record_count: number;
  };
  readonly prefix_records: readonly NormalizedNetworkPrefixRecord[];
  readonly asn_records: readonly NormalizedNetworkAsnRecord[];
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface NormalizeNetworkRegistrySnapshotInput {
  readonly ip_prefixes?: unknown;
  readonly ip_prefix_list?: unknown;
  readonly prefixes?: unknown;
  readonly bgp_prefixes?: unknown;
  readonly bgp_prefix_table?: unknown;
  readonly asns?: unknown;
  readonly asn_list?: unknown;
  readonly asn_policy?: unknown;
  readonly asn_allow_deny_list?: unknown;
  readonly asn_observations?: unknown;
  readonly observations?: unknown;
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly output?: unknown;
}

interface ParserOutputCandidate {
  readonly artifact?: {
    readonly type?: unknown;
  };
  readonly observed?: unknown;
  readonly warnings?: unknown;
}

interface ParsedIpPrefixInput {
  readonly sourceType: NetworkRegistryInputSourceType;
  readonly entries: readonly IpPrefixListEntry[];
  readonly warnings: readonly string[];
}

interface ParsedBgpPrefixInput {
  readonly sourceType: NetworkRegistryInputSourceType;
  readonly entries: readonly BgpPrefixTableEntry[];
  readonly warnings: readonly string[];
}

interface ParsedAsnInput {
  readonly sourceType: NetworkRegistryInputSourceType;
  readonly entries: readonly AsnListEntry[];
  readonly warnings: readonly string[];
}

interface ParsedAsnPolicyInput {
  readonly sourceType: NetworkRegistryInputSourceType;
  readonly entries: readonly AsnAllowDenyEntry[];
  readonly warnings: readonly string[];
}

interface ParsedAsnObservationInput {
  readonly sourceType: NetworkRegistryInputSourceType;
  readonly entries: readonly AsnObservationEntry[];
  readonly warnings: readonly string[];
}

function assertString(input: string): void {
  if (typeof input !== "string") {
    throw new Error("normalize_network_registry_snapshot input must be a string");
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error("normalize_network_registry_snapshot input must not be empty");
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
    throw new Error("normalize_network_registry_snapshot input must be a JSON object");
  }
}

function firstPresent(record: NormalizeNetworkRegistrySnapshotInput, keys: readonly (keyof NormalizeNetworkRegistrySnapshotInput)[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined) {
      return record[key];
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

  throw new Error(`normalize_network_registry_snapshot ${fieldName} field must be a string or object`);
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

function numberArray(value: unknown): number[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return [...new Set(value.filter((entry): entry is number => typeof entry === "number"))].sort((left, right) => left - right);
}

function sourceTypes<T extends string>(values: readonly T[]): T[] {
  return uniqueSorted(values) as T[];
}

function parserOutputType(value: unknown): unknown {
  const unwrapped = unwrapRunResult(value);
  if (!isRecord(unwrapped)) {
    return undefined;
  }

  const candidate = unwrapped as ParserOutputCandidate;
  return candidate.artifact?.type;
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
      (entry.prefix_length === null || typeof entry.prefix_length === "number")
    );
  });
}

function entriesFromBgpPrefixTable(value: ParseBgpPrefixTableOutput): readonly BgpPrefixTableEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is BgpPrefixTableEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return (
      typeof entry.line === "number" &&
      typeof entry.value === "string" &&
      typeof entry.normalized_prefix === "string" &&
      (entry.ip_version === "ipv4" || entry.ip_version === "ipv6") &&
      typeof entry.prefix_length === "number" &&
      typeof entry.origin_asn === "string" &&
      typeof entry.origin_asn_number === "number"
    );
  });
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

function entriesFromAsnPolicy(value: ParseAsnAllowDenyListOutput): readonly AsnAllowDenyEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is AsnAllowDenyEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return (
      typeof entry.line === "number" &&
      typeof entry.normalized_asn === "string" &&
      typeof entry.asn_number === "number" &&
      (entry.action === "allow" || entry.action === "deny")
    );
  });
}

function entriesFromAsnObservations(value: ParseAsnObservationsOutput): readonly AsnObservationEntry[] {
  const observed = isRecord(value.observed) ? value.observed : undefined;
  const entries = observed?.entries;

  if (!Array.isArray(entries)) {
    return [];
  }

  return entries.filter((entry): entry is AsnObservationEntry => {
    if (!isRecord(entry)) {
      return false;
    }

    return typeof entry.line === "number" && typeof entry.normalized_asn === "string" && typeof entry.asn_number === "number";
  });
}

function parseIpPrefixInput(value: unknown): ParsedIpPrefixInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "ip_prefix_list") {
    const candidate = unwrapped as ParseIpPrefixListOutput;
    const entries = entriesFromIpPrefixList(candidate);
    if (entries.length === 0) {
      throw new Error("normalize_network_registry_snapshot ip prefix list input did not contain any entries");
    }

    return { sourceType: "ip_prefix_list", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseIpPrefixList(stringifyArtifactValue(value, "ip_prefixes"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function parseBgpPrefixInput(value: unknown): ParsedBgpPrefixInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "bgp_prefix_table") {
    const candidate = unwrapped as ParseBgpPrefixTableOutput;
    const entries = entriesFromBgpPrefixTable(candidate);
    if (entries.length === 0) {
      throw new Error("normalize_network_registry_snapshot BGP prefix table input did not contain any entries");
    }

    return { sourceType: "bgp_prefix_table", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseBgpPrefixTable(stringifyArtifactValue(value, "bgp_prefixes"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function parseAsnInput(value: unknown): ParsedAsnInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "asn_list") {
    const candidate = unwrapped as ParseAsnListOutput;
    const entries = entriesFromAsnList(candidate);
    if (entries.length === 0) {
      throw new Error("normalize_network_registry_snapshot ASN list input did not contain any entries");
    }

    return { sourceType: "asn_list", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseAsnList(stringifyArtifactValue(value, "asns"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function parseAsnPolicyInput(value: unknown): ParsedAsnPolicyInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "asn_allow_deny_list") {
    const candidate = unwrapped as ParseAsnAllowDenyListOutput;
    const entries = entriesFromAsnPolicy(candidate);
    if (entries.length === 0) {
      throw new Error("normalize_network_registry_snapshot ASN policy input did not contain any entries");
    }

    return { sourceType: "asn_allow_deny_list", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseAsnAllowDenyList(stringifyArtifactValue(value, "asn_policy"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function parseAsnObservationInput(value: unknown): ParsedAsnObservationInput {
  const unwrapped = unwrapRunResult(value);
  if (parserOutputType(value) === "asn_observations") {
    const candidate = unwrapped as ParseAsnObservationsOutput;
    const entries = entriesFromAsnObservations(candidate);
    if (entries.length === 0) {
      throw new Error("normalize_network_registry_snapshot ASN observations input did not contain any entries");
    }

    return { sourceType: "asn_observations", entries, warnings: stringArray(candidate.warnings) };
  }

  const parsed = parseAsnObservations(stringifyArtifactValue(value, "asn_observations"));
  return { sourceType: "raw_text", entries: parsed.observed.entries, warnings: parsed.warnings };
}

function hostPrefix(entry: IpPrefixListEntry): string {
  if (entry.prefix_length !== null) {
    return entry.normalized_value;
  }

  return `${entry.normalized_address}/${entry.ip_version === "ipv4" ? 32 : 128}`;
}

function hostPrefixLength(entry: IpPrefixListEntry): number {
  return entry.prefix_length ?? (entry.ip_version === "ipv4" ? 32 : 128);
}

function prefixRecords(
  ipPrefixEntries: readonly IpPrefixListEntry[],
  bgpEntries: readonly BgpPrefixTableEntry[]
): NormalizedNetworkPrefixRecord[] {
  const byPrefix = new Map<
    string,
    {
      ipVersion: IpAddressVersion;
      prefixLength: number;
      sourceEntries: NetworkRegistryPrefixSourceEntry[];
      originAsns: string[];
      originAsnNumbers: number[];
    }
  >();

  for (const entry of ipPrefixEntries) {
    const normalizedPrefix = hostPrefix(entry);
    const current = byPrefix.get(normalizedPrefix) ?? {
      ipVersion: entry.ip_version,
      prefixLength: hostPrefixLength(entry),
      sourceEntries: [],
      originAsns: [],
      originAsnNumbers: [],
    };

    current.sourceEntries.push({
      source_type: "ip_prefix_list",
      line: entry.line,
      value: entry.value,
      comment: entry.comment,
      origin_asn: null,
    });
    byPrefix.set(normalizedPrefix, current);
  }

  for (const entry of bgpEntries) {
    const current = byPrefix.get(entry.normalized_prefix) ?? {
      ipVersion: entry.ip_version,
      prefixLength: entry.prefix_length,
      sourceEntries: [],
      originAsns: [],
      originAsnNumbers: [],
    };

    current.sourceEntries.push({
      source_type: "bgp_prefix_table",
      line: entry.line,
      value: entry.value,
      comment: entry.comment,
      origin_asn: entry.origin_asn,
    });
    current.originAsns.push(entry.origin_asn);
    current.originAsnNumbers.push(entry.origin_asn_number);
    byPrefix.set(entry.normalized_prefix, current);
  }

  return [...byPrefix.entries()]
    .map(([normalizedPrefix, value]) => {
      const origins = uniqueSorted(value.originAsns);
      return {
        normalized_prefix: normalizedPrefix,
        ip_version: value.ipVersion,
        prefix_length: value.prefixLength,
        source_types: sourceTypes(value.sourceEntries.map((entry) => entry.source_type)),
        source_entries: value.sourceEntries.sort((left, right) => left.line - right.line),
        origin_asns: origins,
        origin_asn_numbers: numberArray(value.originAsnNumbers),
        entry_count: value.sourceEntries.length,
        duplicate_count: Math.max(0, value.sourceEntries.length - 1),
        origin_conflict: origins.length > 1,
      };
    })
    .sort((left, right) => left.normalized_prefix.localeCompare(right.normalized_prefix));
}

function addAsnSource(
  byAsn: Map<
    string,
    {
      asnNumber: number;
      sourceEntries: NetworkRegistryAsnSourceEntry[];
      policyActions: AsnPolicyAction[];
      originPrefixes: string[];
      indicators: string[];
    }
  >,
  normalizedAsn: string,
  asnNumber: number,
  sourceEntry: NetworkRegistryAsnSourceEntry
): void {
  const current = byAsn.get(normalizedAsn) ?? {
    asnNumber,
    sourceEntries: [],
    policyActions: [],
    originPrefixes: [],
    indicators: [],
  };

  current.sourceEntries.push(sourceEntry);
  if (sourceEntry.action !== null) {
    current.policyActions.push(sourceEntry.action);
  }
  if (sourceEntry.origin_prefix !== null) {
    current.originPrefixes.push(sourceEntry.origin_prefix);
  }
  if (sourceEntry.indicator !== null) {
    current.indicators.push(sourceEntry.indicator);
  }

  byAsn.set(normalizedAsn, current);
}

function asnRecords(
  asnEntries: readonly AsnListEntry[],
  policyEntries: readonly AsnAllowDenyEntry[],
  observationEntries: readonly AsnObservationEntry[],
  bgpEntries: readonly BgpPrefixTableEntry[]
): NormalizedNetworkAsnRecord[] {
  const byAsn = new Map<
    string,
    {
      asnNumber: number;
      sourceEntries: NetworkRegistryAsnSourceEntry[];
      policyActions: AsnPolicyAction[];
      originPrefixes: string[];
      indicators: string[];
    }
  >();

  for (const entry of asnEntries) {
    addAsnSource(byAsn, entry.normalized_asn, entry.asn_number, {
      source_type: "asn_list",
      line: entry.line,
      value: entry.value,
      action: null,
      indicator: null,
      origin_prefix: null,
      comment: entry.comment,
    });
  }

  for (const entry of policyEntries) {
    addAsnSource(byAsn, entry.normalized_asn, entry.asn_number, {
      source_type: "asn_allow_deny_list",
      line: entry.line,
      value: entry.value,
      action: entry.action,
      indicator: null,
      origin_prefix: null,
      comment: entry.comment,
    });
  }

  for (const entry of observationEntries) {
    addAsnSource(byAsn, entry.normalized_asn, entry.asn_number, {
      source_type: "asn_observations",
      line: entry.line,
      value: entry.value,
      action: null,
      indicator: entry.indicator,
      origin_prefix: null,
      comment: entry.comment,
    });
  }

  for (const entry of bgpEntries) {
    addAsnSource(byAsn, entry.origin_asn, entry.origin_asn_number, {
      source_type: "bgp_prefix_table",
      line: entry.line,
      value: entry.value,
      action: null,
      indicator: null,
      origin_prefix: entry.normalized_prefix,
      comment: entry.comment,
    });
  }

  return [...byAsn.entries()]
    .map(([normalizedAsn, value]) => {
      const actions = sourceTypes(value.policyActions);
      const observationCount = value.sourceEntries.filter((entry) => entry.source_type === "asn_observations").length;
      return {
        normalized_asn: normalizedAsn,
        asn_number: value.asnNumber,
        source_types: sourceTypes(value.sourceEntries.map((entry) => entry.source_type)),
        source_entries: value.sourceEntries.sort((left, right) => left.line - right.line),
        policy_actions: actions,
        policy_conflict: actions.includes("allow") && actions.includes("deny"),
        origin_prefixes: uniqueSorted(value.originPrefixes),
        indicators: uniqueSorted(value.indicators),
        observation_count: observationCount,
        entry_count: value.sourceEntries.length,
      };
    })
    .sort((left, right) => left.asn_number - right.asn_number);
}

function typedSingleSourceInput(value: ParserOutputCandidate): NormalizeNetworkRegistrySnapshotInput | null {
  switch (value.artifact?.type) {
    case "ip_prefix_list":
      return { ip_prefixes: value };
    case "bgp_prefix_table":
      return { bgp_prefixes: value };
    case "asn_list":
      return { asns: value };
    case "asn_allow_deny_list":
      return { asn_policy: value };
    case "asn_observations":
      return { asn_observations: value };
    default:
      return null;
  }
}

export function normalizeNetworkRegistrySnapshot(input: string): NormalizeNetworkRegistrySnapshotOutput {
  assertString(input);

  const parsedInput = parseJsonValue(input);
  const unwrapped = unwrapRunResult(parsedInput);
  if (!isRecord(unwrapped)) {
    throw new Error("normalize_network_registry_snapshot input must be a JSON object with at least one network registry field");
  }

  const typedInput = typedSingleSourceInput(unwrapped as ParserOutputCandidate);
  const registryInput = typedInput ?? (unwrapped as NormalizeNetworkRegistrySnapshotInput);
  const inputSourceTypes: Record<string, NetworkRegistryInputSourceType> = {};
  const warnings: string[] = [];

  const ipPrefixValue = firstPresent(registryInput, ["ip_prefixes", "ip_prefix_list", "prefixes"]);
  const bgpPrefixValue = firstPresent(registryInput, ["bgp_prefixes", "bgp_prefix_table"]);
  const asnValue = firstPresent(registryInput, ["asns", "asn_list"]);
  const asnPolicyValue = firstPresent(registryInput, ["asn_policy", "asn_allow_deny_list"]);
  const asnObservationValue = firstPresent(registryInput, ["asn_observations", "observations"]);

  const ipPrefixes = ipPrefixValue === undefined ? undefined : parseIpPrefixInput(ipPrefixValue);
  if (ipPrefixes) {
    inputSourceTypes.ip_prefixes = ipPrefixes.sourceType;
    warnings.push(...ipPrefixes.warnings);
  }

  const bgpPrefixes = bgpPrefixValue === undefined ? undefined : parseBgpPrefixInput(bgpPrefixValue);
  if (bgpPrefixes) {
    inputSourceTypes.bgp_prefixes = bgpPrefixes.sourceType;
    warnings.push(...bgpPrefixes.warnings);
  }

  const asns = asnValue === undefined ? undefined : parseAsnInput(asnValue);
  if (asns) {
    inputSourceTypes.asns = asns.sourceType;
    warnings.push(...asns.warnings);
  }

  const asnPolicy = asnPolicyValue === undefined ? undefined : parseAsnPolicyInput(asnPolicyValue);
  if (asnPolicy) {
    inputSourceTypes.asn_policy = asnPolicy.sourceType;
    warnings.push(...asnPolicy.warnings);
  }

  const asnObservations = asnObservationValue === undefined ? undefined : parseAsnObservationInput(asnObservationValue);
  if (asnObservations) {
    inputSourceTypes.asn_observations = asnObservations.sourceType;
    warnings.push(...asnObservations.warnings);
  }

  if (!ipPrefixes && !bgpPrefixes && !asns && !asnPolicy && !asnObservations) {
    throw new Error("normalize_network_registry_snapshot input must include at least one supported network registry field");
  }

  const prefixes = prefixRecords(ipPrefixes?.entries ?? [], bgpPrefixes?.entries ?? []);
  const normalizedAsns = asnRecords(
    asns?.entries ?? [],
    asnPolicy?.entries ?? [],
    asnObservations?.entries ?? [],
    bgpPrefixes?.entries ?? []
  );

  if (prefixes.length === 0 && normalizedAsns.length === 0) {
    throw new Error("normalize_network_registry_snapshot input did not contain any network registry records");
  }

  const prefixOriginConflicts = prefixes.filter((record) => record.origin_conflict);
  const asnPolicyConflicts = normalizedAsns.filter((record) => record.policy_conflict);
  warnings.push(
    ...prefixOriginConflicts.map(
      (record) => `Prefix ${record.normalized_prefix} has multiple observed origin ASNs in the local registry snapshot.`
    ),
    ...asnPolicyConflicts.map(
      (record) => `ASN ${record.normalized_asn} has both allow and deny policy observations in the local registry snapshot.`
    )
  );

  return {
    artifact: {
      id: "artifact_normalized_network_registry_snapshot",
      type: "normalized_network_registry_snapshot",
    },
    observed: {
      input_source_types: inputSourceTypes,
      parsed_ip_prefix_entry_count: ipPrefixes?.entries.length ?? 0,
      parsed_bgp_prefix_entry_count: bgpPrefixes?.entries.length ?? 0,
      parsed_asn_entry_count: asns?.entries.length ?? 0,
      parsed_asn_policy_entry_count: asnPolicy?.entries.length ?? 0,
      parsed_asn_observation_count: asnObservations?.entries.length ?? 0,
      normalized_prefix_record_count: prefixes.length,
      normalized_asn_record_count: normalizedAsns.length,
      ipv4_prefix_record_count: prefixes.filter((record) => record.ip_version === "ipv4").length,
      ipv6_prefix_record_count: prefixes.filter((record) => record.ip_version === "ipv6").length,
      duplicate_prefix_record_count: prefixes.filter((record) => record.duplicate_count > 0).length,
      prefix_origin_conflict_count: prefixOriginConflicts.length,
      asn_policy_conflict_count: asnPolicyConflicts.length,
      allow_asn_record_count: normalizedAsns.filter((record) => record.policy_actions.includes("allow")).length,
      deny_asn_record_count: normalizedAsns.filter((record) => record.policy_actions.includes("deny")).length,
    },
    prefix_records: prefixes,
    asn_records: normalizedAsns,
    limitations: [
      "normalize_network_registry_snapshot normalizes user-provided local registry observations only.",
      "Prefix and ASN records are local observations, not current Internet routing, ownership, reputation, or reachability assertions.",
      "No live RIR, RDAP, DNS, BGP, RPKI, reputation, or provider enrichment is performed.",
      "IPv6 values use parser-level textual normalization and are not fully expanded canonical address forms.",
    ],
    warnings,
  };
}

export const normalizeNetworkRegistrySnapshotSkill: Skill<string, NormalizeNetworkRegistrySnapshotOutput> = {
  metadata: {
    name: "normalize_network_registry_snapshot",
    version: "0.1.0",
    category: "transform",
    description:
      "Normalize local IP prefix, BGP prefix, ASN, ASN policy, and ASN observation artifacts into lookup-ready local registry records.",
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
        "Transforms attacker-controlled network registry text or parsed output into deduplicated local records.",
        "Does not perform live registry lookup, network access, persistence, external binary execution, reputation checks, or scoring.",
        "Hosted exposure remains allowlist-only because network registry snapshots can disclose sensitive infrastructure or detection policy.",
      ],
    },
  },

  run(input: string) {
    return normalizeNetworkRegistrySnapshot(input);
  },
};
