import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  countValues,
  detectLineEnding,
  normalizeListInput,
  parseAsnToken,
  splitLines,
  stripInlineComment,
  type AsnListLineEnding,
} from "./asnParsing.js";
import { parseIpPrefixList, type IpAddressVersion } from "./parseIpPrefixList.js";

export type RouteviewsPrefixOriginType = "single" | "set";

export interface RouteviewsPrefix2AsEntry {
  readonly line: number;
  readonly value: string;
  readonly prefix: string;
  readonly prefix_length_token: string;
  readonly origin_asns_token: string;
  readonly normalized_prefix: string;
  readonly ip_version: IpAddressVersion;
  readonly prefix_length: number;
  readonly origin_asns: readonly string[];
  readonly origin_asn_numbers: readonly number[];
  readonly origin_type: RouteviewsPrefixOriginType;
  readonly comment: string | null;
}

export interface RouteviewsPrefix2AsDuplicateEntry {
  readonly normalized_prefix: string;
  readonly origin_asns: readonly string[];
  readonly first_line: number;
  readonly duplicate_line: number;
  readonly occurrences: number;
}

export interface RouteviewsPrefix2AsOriginConflict {
  readonly normalized_prefix: string;
  readonly origin_sets: readonly string[];
  readonly lines: readonly number[];
}

export interface RouteviewsPrefix2AsInvalidLine {
  readonly line: number;
  readonly value: string;
  readonly reason: string;
}

export interface ParseRouteviewsPrefix2AsSnapshotOutput {
  readonly artifact: {
    readonly id: "artifact_routeviews_prefix2as_snapshot";
    readonly type: "routeviews_prefix2as_snapshot";
  };
  readonly observed: {
    readonly line_ending: AsnListLineEnding;
    readonly physical_line_count: number;
    readonly blank_line_count: number;
    readonly comment_line_count: number;
    readonly nonempty_line_count: number;
    readonly inline_comment_count: number;
    readonly valid_entry_count: number;
    readonly malformed_line_count: number;
    readonly ipv4_prefix_count: number;
    readonly ipv6_prefix_count: number;
    readonly unique_prefix_count: number;
    readonly unique_origin_asn_count: number;
    readonly multi_origin_record_count: number;
    readonly duplicate_entry_count: number;
    readonly conflicting_prefix_count: number;
    readonly prefix_lengths: Record<string, number>;
    readonly origin_asn_counts: Record<string, number>;
    readonly prefix_counts: Record<string, number>;
    readonly entries: readonly RouteviewsPrefix2AsEntry[];
    readonly duplicate_entries: readonly RouteviewsPrefix2AsDuplicateEntry[];
    readonly conflicting_prefixes: readonly RouteviewsPrefix2AsOriginConflict[];
    readonly invalid_lines: readonly RouteviewsPrefix2AsInvalidLine[];
  };
  readonly warnings: readonly string[];
  readonly limitations: readonly string[];
}

interface ParsedPrefixToken {
  readonly normalized_prefix: string;
  readonly ip_version: IpAddressVersion;
  readonly prefix_length: number;
}

interface ParsedOriginAsns {
  readonly origin_asns: readonly string[];
  readonly origin_asn_numbers: readonly number[];
  readonly origin_type: RouteviewsPrefixOriginType;
}

interface ParsedRouteviewsRow {
  readonly prefix: string;
  readonly prefix_length_token: string;
  readonly origin_asns_token: string;
  readonly normalized_prefix: string;
  readonly ip_version: IpAddressVersion;
  readonly prefix_length: number;
  readonly origin_asns: readonly string[];
  readonly origin_asn_numbers: readonly number[];
  readonly origin_type: RouteviewsPrefixOriginType;
}

function increment(record: Record<string, number>, key: string): void {
  record[key] = (record[key] ?? 0) + 1;
}

function parsePrefixLength(value: string): number | null {
  if (!/^\d+$/.test(value)) {
    return null;
  }

  const prefixLength = Number(value);
  return Number.isInteger(prefixLength) ? prefixLength : null;
}

function parsePrefixFields(prefix: string, prefixLengthToken: string): { parsed: ParsedPrefixToken | null; reason: string | null } {
  const prefixLength = parsePrefixLength(prefixLengthToken);
  if (prefixLength === null) {
    return { parsed: null, reason: "invalid prefix length" };
  }

  try {
    const output = parseIpPrefixList(`${prefix}/${prefixLength}`);
    const entry = output.observed.entries[0];
    if (!entry || entry.kind !== "cidr" || entry.prefix_length === null) {
      return { parsed: null, reason: "invalid prefix or prefix length" };
    }

    return {
      parsed: {
        normalized_prefix: entry.normalized_value,
        ip_version: entry.ip_version,
        prefix_length: entry.prefix_length,
      },
      reason: null,
    };
  } catch {
    return { parsed: null, reason: "invalid prefix or prefix length" };
  }
}

function parseOriginAsns(value: string): { parsed: ParsedOriginAsns | null; reason: string | null } {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return { parsed: null, reason: "missing origin ASN" };
  }

  const unwrapped = trimmed.startsWith("{") && trimmed.endsWith("}")
    ? trimmed.slice(1, -1)
    : trimmed;
  const tokens = unwrapped
    .split(/[,_]+/)
    .map((token) => token.trim())
    .filter((token) => token.length > 0);

  if (tokens.length === 0) {
    return { parsed: null, reason: "missing origin ASN" };
  }

  const byNumber = new Map<number, string>();
  for (const token of tokens) {
    const parsed = parseAsnToken(token);
    if (parsed === null) {
      return { parsed: null, reason: `invalid origin ASN token ${token}` };
    }

    byNumber.set(parsed.asn_number, parsed.normalized_asn);
  }

  const originAsnNumbers = Array.from(byNumber.keys()).sort((left, right) => left - right);
  const originAsns = originAsnNumbers.map((asnNumber) => byNumber.get(asnNumber) ?? `AS${asnNumber}`);

  return {
    parsed: {
      origin_asns: originAsns,
      origin_asn_numbers: originAsnNumbers,
      origin_type: originAsns.length > 1 ? "set" : "single",
    },
    reason: null,
  };
}

function parseRouteviewsRow(value: string): { parsed: ParsedRouteviewsRow | null; reason: string | null } {
  const tokens = value.split(/\s+/).map((token) => token.trim()).filter((token) => token.length > 0);
  if (tokens.length !== 3) {
    return { parsed: null, reason: "row must contain prefix, prefix length, and origin ASN fields" };
  }

  const [prefix = "", prefixLengthToken = "", originAsnsToken = ""] = tokens;
  const prefixResult = parsePrefixFields(prefix, prefixLengthToken);
  if (prefixResult.parsed === null) {
    return { parsed: null, reason: prefixResult.reason ?? "invalid prefix fields" };
  }

  const originResult = parseOriginAsns(originAsnsToken);
  if (originResult.parsed === null) {
    return { parsed: null, reason: originResult.reason ?? "invalid origin ASN field" };
  }

  return {
    parsed: {
      prefix,
      prefix_length_token: prefixLengthToken,
      origin_asns_token: originAsnsToken,
      normalized_prefix: prefixResult.parsed.normalized_prefix,
      ip_version: prefixResult.parsed.ip_version,
      prefix_length: prefixResult.parsed.prefix_length,
      origin_asns: originResult.parsed.origin_asns,
      origin_asn_numbers: originResult.parsed.origin_asn_numbers,
      origin_type: originResult.parsed.origin_type,
    },
    reason: null,
  };
}

function originSetKey(originAsns: readonly string[]): string {
  return originAsns.join(",");
}

function duplicateEntries(entries: readonly RouteviewsPrefix2AsEntry[]): RouteviewsPrefix2AsDuplicateEntry[] {
  const seen = new Map<string, { firstLine: number; count: number }>();
  const duplicates: RouteviewsPrefix2AsDuplicateEntry[] = [];

  for (const entry of entries) {
    const key = `${entry.normalized_prefix}:${originSetKey(entry.origin_asns)}`;
    const current = seen.get(key);
    if (current === undefined) {
      seen.set(key, { firstLine: entry.line, count: 1 });
      continue;
    }

    current.count += 1;
    duplicates.push({
      normalized_prefix: entry.normalized_prefix,
      origin_asns: entry.origin_asns,
      first_line: current.firstLine,
      duplicate_line: entry.line,
      occurrences: current.count,
    });
  }

  return duplicates;
}

function conflictingPrefixes(entries: readonly RouteviewsPrefix2AsEntry[]): RouteviewsPrefix2AsOriginConflict[] {
  const byPrefix = new Map<string, { originSets: Set<string>; lines: number[] }>();

  for (const entry of entries) {
    const current = byPrefix.get(entry.normalized_prefix) ?? { originSets: new Set<string>(), lines: [] };
    current.originSets.add(originSetKey(entry.origin_asns));
    current.lines.push(entry.line);
    byPrefix.set(entry.normalized_prefix, current);
  }

  return Array.from(byPrefix.entries())
    .filter(([, value]) => value.originSets.size > 1)
    .map(([normalizedPrefix, value]) => ({
      normalized_prefix: normalizedPrefix,
      origin_sets: Array.from(value.originSets).sort(),
      lines: value.lines,
    }));
}

export function parseRouteviewsPrefix2AsSnapshot(input: string): ParseRouteviewsPrefix2AsSnapshotOutput {
  const text = normalizeListInput(input, "parse_routeviews_prefix2as_snapshot");
  const lineEnding = detectLineEnding(text);
  const lines = splitLines(text);
  const warnings: string[] = [];
  const entries: RouteviewsPrefix2AsEntry[] = [];
  const invalidLines: RouteviewsPrefix2AsInvalidLine[] = [];
  const prefixLengths: Record<string, number> = {};
  const originAsns: string[] = [];
  let blankLineCount = 0;
  let commentLineCount = 0;
  let inlineCommentCount = 0;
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

    const { value, comment } = stripInlineComment(line);
    if (comment !== null) {
      inlineCommentCount += 1;
    }

    if (value.length === 0) {
      commentLineCount += 1;
      continue;
    }

    const { parsed, reason } = parseRouteviewsRow(value);
    if (parsed === null) {
      const message = `RouteViews prefix2as snapshot line ${lineNumber} is invalid: ${reason ?? "invalid prefix2as row"}.`;
      warnings.push(message);
      invalidLines.push({ line: lineNumber, value, reason: reason ?? "invalid prefix2as row" });
      continue;
    }

    increment(prefixLengths, String(parsed.prefix_length));
    originAsns.push(...parsed.origin_asns);
    entries.push({
      line: lineNumber,
      value,
      prefix: parsed.prefix,
      prefix_length_token: parsed.prefix_length_token,
      origin_asns_token: parsed.origin_asns_token,
      normalized_prefix: parsed.normalized_prefix,
      ip_version: parsed.ip_version,
      prefix_length: parsed.prefix_length,
      origin_asns: parsed.origin_asns,
      origin_asn_numbers: parsed.origin_asn_numbers,
      origin_type: parsed.origin_type,
      comment,
    });
  }

  if (entries.length === 0) {
    throw new Error("parse_routeviews_prefix2as_snapshot input did not contain any valid prefix-to-AS rows");
  }

  if (lineEnding === "mixed") {
    warnings.push("RouteViews prefix2as snapshot input contains mixed line endings.");
  }

  const duplicates = duplicateEntries(entries);
  const conflicts = conflictingPrefixes(entries);

  return {
    artifact: {
      id: "artifact_routeviews_prefix2as_snapshot",
      type: "routeviews_prefix2as_snapshot",
    },
    observed: {
      line_ending: lineEnding,
      physical_line_count: lines.length,
      blank_line_count: blankLineCount,
      comment_line_count: commentLineCount,
      nonempty_line_count: nonemptyLineCount,
      inline_comment_count: inlineCommentCount,
      valid_entry_count: entries.length,
      malformed_line_count: invalidLines.length,
      ipv4_prefix_count: entries.filter((entry) => entry.ip_version === "ipv4").length,
      ipv6_prefix_count: entries.filter((entry) => entry.ip_version === "ipv6").length,
      unique_prefix_count: new Set(entries.map((entry) => entry.normalized_prefix)).size,
      unique_origin_asn_count: new Set(originAsns).size,
      multi_origin_record_count: entries.filter((entry) => entry.origin_type === "set").length,
      duplicate_entry_count: duplicates.length,
      conflicting_prefix_count: conflicts.length,
      prefix_lengths: prefixLengths,
      origin_asn_counts: countValues(originAsns),
      prefix_counts: countValues(entries.map((entry) => entry.normalized_prefix)),
      entries,
      duplicate_entries: duplicates,
      conflicting_prefixes: conflicts,
      invalid_lines: invalidLines,
    },
    warnings,
    limitations: [
      "parse_routeviews_prefix2as_snapshot parses user-provided local prefix-to-AS snapshot text only; it does not query RouteViews, CAIDA, RIR, RDAP, BGP, RPKI, DNS, or provider services.",
      "Prefix-to-AS rows are treated as local routing-origin observations, not current routing validity, reachability, ownership, attribution, or reputation conclusions.",
      "Multi-origin rows preserve local origin ASN sets without deciding whether the origin set is legitimate, suspicious, or currently routed.",
    ],
  };
}

export const parseRouteviewsPrefix2AsSnapshotSkill: Skill<string, ParseRouteviewsPrefix2AsSnapshotOutput> = {
  metadata: {
    name: "parse_routeviews_prefix2as_snapshot",
    version: "0.1.0",
    category: "parser",
    description:
      "Parse local RouteViews/CAIDA-style prefix-to-AS snapshot rows into structured prefix and origin ASN observations without live routing lookup or validation.",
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
        "Parses attacker-controlled local prefix-to-AS snapshot text into structured observations.",
        "Does not perform live RouteViews, CAIDA, RIR, RDAP, DNS, BGP, RPKI, reputation, provider, persistence, external binary execution, or scoring behavior.",
        "Hosted exposure remains allowlist-only because prefix-to-AS snapshots can disclose sensitive infrastructure analysis context or detection policy.",
      ],
    },
  },

  run(input: string) {
    return parseRouteviewsPrefix2AsSnapshot(input);
  },
};
