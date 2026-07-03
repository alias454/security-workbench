import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import { countValues, detectLineEnding, normalizeListInput, parseAsnToken, splitLines, type AsnListLineEnding } from "./asnParsing.js";

export type RirDelegatedResourceType = "asn" | "ipv4" | "ipv6";
export type RirDelegatedRecordKind = "version" | "summary" | "resource";

export interface RirDelegatedVersionRecord {
  readonly line: number;
  readonly kind: "version";
  readonly registry: string;
  readonly serial: string;
  readonly record_count: number;
  readonly start_date: string;
  readonly end_date: string;
  readonly utc_offset: string;
  readonly extra_fields: readonly string[];
}

export interface RirDelegatedSummaryRecord {
  readonly line: number;
  readonly kind: "summary";
  readonly registry: string;
  readonly resource_type: RirDelegatedResourceType;
  readonly count: number;
  readonly extra_fields: readonly string[];
}

export interface RirDelegatedResourceRecordBase {
  readonly line: number;
  readonly kind: "resource";
  readonly registry: string;
  readonly country_code: string;
  readonly resource_type: RirDelegatedResourceType;
  readonly start: string;
  readonly value: string;
  readonly date: string;
  readonly status: string;
  readonly extra_fields: readonly string[];
}

export interface RirDelegatedAsnResourceRecord extends RirDelegatedResourceRecordBase {
  readonly resource_type: "asn";
  readonly asn_start: number;
  readonly asn_count: number;
  readonly asn_end: number;
  readonly normalized_start_asn: string;
  readonly normalized_end_asn: string;
}

export interface RirDelegatedIpv4ResourceRecord extends RirDelegatedResourceRecordBase {
  readonly resource_type: "ipv4";
  readonly ipv4_start: string;
  readonly ipv4_count: number;
  readonly ipv4_end: string;
}

export interface RirDelegatedIpv6ResourceRecord extends RirDelegatedResourceRecordBase {
  readonly resource_type: "ipv6";
  readonly ipv6_start: string;
  readonly ipv6_prefix_length: number;
}

export type RirDelegatedResourceRecord =
  | RirDelegatedAsnResourceRecord
  | RirDelegatedIpv4ResourceRecord
  | RirDelegatedIpv6ResourceRecord;

export interface RirDelegatedStatsInvalidLine {
  readonly line: number;
  readonly value: string;
  readonly reason: string;
}

export interface ParseRirDelegatedStatsOutput {
  readonly artifact: {
    readonly id: "artifact_rir_delegated_stats";
    readonly type: "rir_delegated_stats";
  };
  readonly observed: {
    readonly line_ending: AsnListLineEnding;
    readonly physical_line_count: number;
    readonly blank_line_count: number;
    readonly comment_line_count: number;
    readonly nonempty_line_count: number;
    readonly valid_record_count: number;
    readonly version_record_count: number;
    readonly summary_record_count: number;
    readonly resource_record_count: number;
    readonly asn_record_count: number;
    readonly ipv4_record_count: number;
    readonly ipv6_record_count: number;
    readonly malformed_line_count: number;
    readonly extra_field_record_count: number;
    readonly unique_registry_count: number;
    readonly unique_country_count: number;
    readonly registry_counts: Record<string, number>;
    readonly country_counts: Record<string, number>;
    readonly resource_type_counts: Record<string, number>;
    readonly status_counts: Record<string, number>;
    readonly date_counts: Record<string, number>;
    readonly version_records: readonly RirDelegatedVersionRecord[];
    readonly summary_records: readonly RirDelegatedSummaryRecord[];
    readonly resource_records: readonly RirDelegatedResourceRecord[];
    readonly invalid_lines: readonly RirDelegatedStatsInvalidLine[];
  };
  readonly warnings: readonly string[];
  readonly limitations: readonly string[];
}

type ParsedRirDelegatedStatsLine =
  | { readonly record: RirDelegatedVersionRecord | RirDelegatedSummaryRecord | RirDelegatedResourceRecord; readonly reason: null }
  | { readonly record: null; readonly reason: string };

const RESOURCE_TYPES = new Set<RirDelegatedResourceType>(["asn", "ipv4", "ipv6"]);
const MAX_ASN = 4294967295;
const MAX_IPV4 = 4294967295;
const IPV4_OCTET = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_HEXTET = /^[0-9A-Fa-f]{1,4}$/;

function isResourceType(value: string): value is RirDelegatedResourceType {
  return RESOURCE_TYPES.has(value as RirDelegatedResourceType);
}

function normalizeRegistry(value: string): string | null {
  const normalized = value.trim().toLowerCase();
  return /^[a-z][a-z0-9-]*$/.test(normalized) ? normalized : null;
}

function normalizeCountryCode(value: string): string | null {
  const normalized = value.trim().toUpperCase();
  return /^[A-Z]{2}$/.test(normalized) ? normalized : null;
}

function parseNonNegativeInteger(value: string): number | null {
  if (!/^\d+$/.test(value)) {
    return null;
  }

  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

function parsePositiveInteger(value: string): number | null {
  const parsed = parseNonNegativeInteger(value);
  return parsed !== null && parsed > 0 ? parsed : null;
}

function isDateField(value: string): boolean {
  return /^\d{8}$/.test(value);
}

function parseIpv4Address(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return null;
  }

  let result = 0;
  for (const part of parts) {
    if (!IPV4_OCTET.test(part)) {
      return null;
    }

    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      return null;
    }

    result = (result * 256) + octet;
  }

  return result;
}

function ipv4FromNumber(value: number): string {
  return [
    Math.floor(value / 256 ** 3) % 256,
    Math.floor(value / 256 ** 2) % 256,
    Math.floor(value / 256) % 256,
    value % 256,
  ].join(".");
}

function validHextets(parts: readonly string[]): boolean {
  return parts.every((part) => IPV6_HEXTET.test(part));
}

function splitIpv6Parts(value: string): string[] {
  return value.length === 0 ? [] : value.split(":");
}

function isValidIpv6Address(value: string): boolean {
  if (value.length === 0 || /\s/.test(value) || value.includes("%") || value.includes("[")) {
    return false;
  }

  const doubleColonMatches = value.match(/::/g) ?? [];
  if (doubleColonMatches.length > 1) {
    return false;
  }

  let hextetText = value;
  let embeddedIpv4HextetCount = 0;

  if (value.includes(".")) {
    const lastColonIndex = value.lastIndexOf(":");
    if (lastColonIndex === -1) {
      return false;
    }

    const ipv4Part = value.slice(lastColonIndex + 1);
    if (parseIpv4Address(ipv4Part) === null) {
      return false;
    }

    hextetText = value[lastColonIndex - 1] === ":"
      ? value.slice(0, lastColonIndex + 1)
      : value.slice(0, lastColonIndex);
    embeddedIpv4HextetCount = 2;
  }

  if (hextetText.includes("::")) {
    const [leftText = "", rightText = ""] = hextetText.split("::");
    const leftParts = splitIpv6Parts(leftText);
    const rightParts = splitIpv6Parts(rightText);

    if (!validHextets(leftParts) || !validHextets(rightParts)) {
      return false;
    }

    return leftParts.length + rightParts.length + embeddedIpv4HextetCount < 8;
  }

  const parts = splitIpv6Parts(hextetText);
  return validHextets(parts) && parts.length + embeddedIpv4HextetCount === 8;
}

function parseVersionRecord(lineNumber: number, fields: readonly string[]): ParsedRirDelegatedStatsLine {
  if (fields.length < 7) {
    return { record: null, reason: "version record must contain at least 7 fields" };
  }

  const registry = normalizeRegistry(fields[1] ?? "");
  if (registry === null) {
    return { record: null, reason: "version record has invalid registry" };
  }

  const recordCount = parseNonNegativeInteger(fields[3] ?? "");
  if (recordCount === null) {
    return { record: null, reason: "version record has invalid record count" };
  }

  const startDate = fields[4] ?? "";
  const endDate = fields[5] ?? "";
  if (!isDateField(startDate) || !isDateField(endDate)) {
    return { record: null, reason: "version record dates must be YYYYMMDD values" };
  }

  const utcOffset = fields[6] ?? "";
  if (!/^[+-]?\d{1,4}$/.test(utcOffset)) {
    return { record: null, reason: "version record has invalid UTC offset" };
  }

  return {
    record: {
      line: lineNumber,
      kind: "version",
      registry,
      serial: fields[2] ?? "",
      record_count: recordCount,
      start_date: startDate,
      end_date: endDate,
      utc_offset: utcOffset,
      extra_fields: fields.slice(7),
    },
    reason: null,
  };
}

function parseSummaryRecord(lineNumber: number, fields: readonly string[]): ParsedRirDelegatedStatsLine {
  if (fields.length < 6) {
    return { record: null, reason: "summary record must contain at least 6 fields" };
  }

  const registry = normalizeRegistry(fields[0] ?? "");
  if (registry === null) {
    return { record: null, reason: "summary record has invalid registry" };
  }

  const resourceType = (fields[2] ?? "").toLowerCase();
  if (!isResourceType(resourceType)) {
    return { record: null, reason: "summary record has invalid resource type" };
  }

  const count = parseNonNegativeInteger(fields[4] ?? "");
  if (count === null) {
    return { record: null, reason: "summary record has invalid count" };
  }

  return {
    record: {
      line: lineNumber,
      kind: "summary",
      registry,
      resource_type: resourceType,
      count,
      extra_fields: fields.slice(6),
    },
    reason: null,
  };
}

function parseAsnResourceRecord(
  lineNumber: number,
  base: RirDelegatedResourceRecordBase,
): ParsedRirDelegatedStatsLine {
  const parsedStart = parseAsnToken(base.start);
  if (parsedStart === null) {
    return { record: null, reason: "ASN resource record has invalid ASN start" };
  }

  const count = parsePositiveInteger(base.value);
  if (count === null) {
    return { record: null, reason: "ASN resource record has invalid count" };
  }

  const asnEnd = parsedStart.asn_number + count - 1;
  if (asnEnd > MAX_ASN) {
    return { record: null, reason: "ASN resource record range exceeds maximum ASN" };
  }

  return {
    record: {
      ...base,
      line: lineNumber,
      resource_type: "asn",
      asn_start: parsedStart.asn_number,
      asn_count: count,
      asn_end: asnEnd,
      normalized_start_asn: parsedStart.normalized_asn,
      normalized_end_asn: `AS${asnEnd}`,
    },
    reason: null,
  };
}

function parseIpv4ResourceRecord(
  lineNumber: number,
  base: RirDelegatedResourceRecordBase,
): ParsedRirDelegatedStatsLine {
  const start = parseIpv4Address(base.start);
  if (start === null) {
    return { record: null, reason: "IPv4 resource record has invalid start address" };
  }

  const count = parsePositiveInteger(base.value);
  if (count === null) {
    return { record: null, reason: "IPv4 resource record has invalid address count" };
  }

  const end = start + count - 1;
  if (end > MAX_IPV4) {
    return { record: null, reason: "IPv4 resource record range exceeds address space" };
  }

  return {
    record: {
      ...base,
      line: lineNumber,
      resource_type: "ipv4",
      ipv4_start: ipv4FromNumber(start),
      ipv4_count: count,
      ipv4_end: ipv4FromNumber(end),
    },
    reason: null,
  };
}

function parseIpv6ResourceRecord(
  lineNumber: number,
  base: RirDelegatedResourceRecordBase,
): ParsedRirDelegatedStatsLine {
  if (!isValidIpv6Address(base.start)) {
    return { record: null, reason: "IPv6 resource record has invalid start address" };
  }

  const prefixLength = parseNonNegativeInteger(base.value);
  if (prefixLength === null || prefixLength > 128) {
    return { record: null, reason: "IPv6 resource record prefix length must be between 0 and 128" };
  }

  return {
    record: {
      ...base,
      line: lineNumber,
      resource_type: "ipv6",
      ipv6_start: base.start.toLowerCase(),
      ipv6_prefix_length: prefixLength,
    },
    reason: null,
  };
}

function parseResourceRecord(lineNumber: number, fields: readonly string[]): ParsedRirDelegatedStatsLine {
  if (fields.length < 7) {
    return { record: null, reason: "resource record must contain at least 7 fields" };
  }

  const registry = normalizeRegistry(fields[0] ?? "");
  if (registry === null) {
    return { record: null, reason: "resource record has invalid registry" };
  }

  const countryCode = normalizeCountryCode(fields[1] ?? "");
  if (countryCode === null) {
    return { record: null, reason: "resource record has invalid country code" };
  }

  const resourceType = (fields[2] ?? "").toLowerCase();
  if (!isResourceType(resourceType)) {
    return { record: null, reason: "resource record has invalid resource type" };
  }

  const date = fields[5] ?? "";
  if (!isDateField(date)) {
    return { record: null, reason: "resource record date must be a YYYYMMDD value" };
  }

  const status = (fields[6] ?? "").toLowerCase();
  if (!/^[a-z][a-z0-9_-]*$/.test(status)) {
    return { record: null, reason: "resource record has invalid status" };
  }

  const base: RirDelegatedResourceRecordBase = {
    line: lineNumber,
    kind: "resource",
    registry,
    country_code: countryCode,
    resource_type: resourceType,
    start: fields[3] ?? "",
    value: fields[4] ?? "",
    date,
    status,
    extra_fields: fields.slice(7),
  };

  switch (resourceType) {
    case "asn":
      return parseAsnResourceRecord(lineNumber, base);
    case "ipv4":
      return parseIpv4ResourceRecord(lineNumber, base);
    case "ipv6":
      return parseIpv6ResourceRecord(lineNumber, base);
  }
}

function parseDelegatedStatsLine(lineNumber: number, value: string): ParsedRirDelegatedStatsLine {
  const fields = value.split("|").map((field) => field.trim());

  if (fields.length < 2) {
    return { record: null, reason: "line must contain pipe-delimited delegated stats fields" };
  }

  if ((fields[0] ?? "").toLowerCase() === "version") {
    return parseVersionRecord(lineNumber, fields);
  }

  if ((fields[1] ?? "") === "*" && (fields[3] ?? "") === "*" && (fields[5] ?? "").toLowerCase() === "summary") {
    return parseSummaryRecord(lineNumber, fields);
  }

  return parseResourceRecord(lineNumber, fields);
}

function recordsWithExtraFields(
  records: readonly (RirDelegatedVersionRecord | RirDelegatedSummaryRecord | RirDelegatedResourceRecord)[],
): number {
  return records.filter((record) => record.extra_fields.length > 0).length;
}

export function parseRirDelegatedStats(input: string): ParseRirDelegatedStatsOutput {
  const text = normalizeListInput(input, "parse_rir_delegated_stats");
  const lineEnding = detectLineEnding(text);
  const lines = splitLines(text);
  const warnings: string[] = [];
  const versionRecords: RirDelegatedVersionRecord[] = [];
  const summaryRecords: RirDelegatedSummaryRecord[] = [];
  const resourceRecords: RirDelegatedResourceRecord[] = [];
  const invalidLines: RirDelegatedStatsInvalidLine[] = [];
  let blankLineCount = 0;
  let commentLineCount = 0;
  let nonemptyLineCount = 0;

  for (const [index, line] of lines.entries()) {
    const lineNumber = index + 1;
    const trimmed = line.trim();

    if (trimmed.length === 0) {
      blankLineCount += 1;
      continue;
    }

    nonemptyLineCount += 1;

    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      commentLineCount += 1;
      continue;
    }

    const { record, reason } = parseDelegatedStatsLine(lineNumber, trimmed);
    if (record === null) {
      const message = `RIR delegated stats line ${lineNumber} is invalid: ${reason}.`;
      warnings.push(message);
      invalidLines.push({ line: lineNumber, value: trimmed, reason });
      continue;
    }

    switch (record.kind) {
      case "version":
        versionRecords.push(record);
        break;
      case "summary":
        summaryRecords.push(record);
        break;
      case "resource":
        resourceRecords.push(record);
        break;
    }
  }

  const validRecordCount = versionRecords.length + summaryRecords.length + resourceRecords.length;
  if (validRecordCount === 0) {
    throw new Error("parse_rir_delegated_stats input did not contain any valid delegated stats records");
  }

  if (lineEnding === "mixed") {
    warnings.push("RIR delegated stats input contains mixed line endings.");
  }

  const registries = resourceRecords.map((record) => record.registry);
  const countries = resourceRecords.map((record) => record.country_code);
  const resourceTypes = resourceRecords.map((record) => record.resource_type);
  const statuses = resourceRecords.map((record) => record.status);
  const dates = resourceRecords.map((record) => record.date);
  const allRecords = [...versionRecords, ...summaryRecords, ...resourceRecords];

  return {
    artifact: {
      id: "artifact_rir_delegated_stats",
      type: "rir_delegated_stats",
    },
    observed: {
      line_ending: lineEnding,
      physical_line_count: lines.length,
      blank_line_count: blankLineCount,
      comment_line_count: commentLineCount,
      nonempty_line_count: nonemptyLineCount,
      valid_record_count: validRecordCount,
      version_record_count: versionRecords.length,
      summary_record_count: summaryRecords.length,
      resource_record_count: resourceRecords.length,
      asn_record_count: resourceRecords.filter((record) => record.resource_type === "asn").length,
      ipv4_record_count: resourceRecords.filter((record) => record.resource_type === "ipv4").length,
      ipv6_record_count: resourceRecords.filter((record) => record.resource_type === "ipv6").length,
      malformed_line_count: invalidLines.length,
      extra_field_record_count: recordsWithExtraFields(allRecords),
      unique_registry_count: new Set(registries).size,
      unique_country_count: new Set(countries).size,
      registry_counts: countValues(registries),
      country_counts: countValues(countries),
      resource_type_counts: countValues(resourceTypes),
      status_counts: countValues(statuses),
      date_counts: countValues(dates),
      version_records: versionRecords,
      summary_records: summaryRecords,
      resource_records: resourceRecords,
      invalid_lines: invalidLines,
    },
    warnings,
    limitations: [
      "parse_rir_delegated_stats parses user-provided local RIR/NRO delegated stats text only.",
      "RIR delegated stats records are allocation or assignment observations, not routing-origin, reachability, reputation, or ownership conclusions.",
      "IPv4 ranges are represented from start address plus count; IPv6 records preserve the delegated prefix length field.",
    ],
  };
}

export const parseRirDelegatedStatsSkill: Skill<string, ParseRirDelegatedStatsOutput> = {
  metadata: {
    name: "parse_rir_delegated_stats",
    version: "0.1.0",
    category: "parser",
    description:
      "Parse local RIR/NRO delegated statistics snapshots into structured ASN, IPv4, IPv6, summary, and version observations without live registry lookup or routing assertions.",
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
      max_input_mb: 5,
      risk: "low",
      rationale: [
        "Parses attacker-controlled RIR/NRO delegated stats text into structured local observations.",
        "Does not perform live RIR, RDAP, DNS, BGP, RPKI, reputation, provider enrichment, persistence, external binary execution, or scoring.",
        "Hosted exposure remains allowlist-only because registry snapshots can disclose analyst datasets or infrastructure scope.",
      ],
    },
  },
  run: parseRirDelegatedStats,
};
