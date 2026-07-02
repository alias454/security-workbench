import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  detectLineEnding,
  incrementCount,
  normalizeInput,
  normalizeMacAddressToken,
  splitLines,
  stripInlineComment,
  type MacAddressFormat,
  type MacOuiLineEnding,
} from "./macParsing.js";

export type { MacAddressFormat, MacOuiLineEnding } from "./macParsing.js";

export interface MacAddressListEntry {
  readonly line: number;
  readonly value: string;
  readonly normalized_mac: string;
  readonly normalized_oui: string;
  readonly octets: readonly string[];
  readonly format: MacAddressFormat;
  readonly note: string | null;
  readonly comment: string | null;
}

export interface MacAddressListDuplicateEntry {
  readonly normalized_mac: string;
  readonly first_line: number;
  readonly duplicate_line: number;
  readonly occurrences: number;
}

export interface MacAddressListInvalidLine {
  readonly line: number;
  readonly value: string;
  readonly reason: string;
}

export interface ParseMacAddressListsOutput {
  readonly artifact: {
    readonly id: "artifact_mac_address_list";
    readonly type: "mac_address_list";
  };
  readonly observed: {
    readonly line_ending: MacOuiLineEnding;
    readonly physical_line_count: number;
    readonly blank_line_count: number;
    readonly comment_line_count: number;
    readonly nonempty_line_count: number;
    readonly inline_comment_count: number;
    readonly valid_entry_count: number;
    readonly unique_mac_count: number;
    readonly unique_oui_count: number;
    readonly malformed_line_count: number;
    readonly duplicate_entry_count: number;
    readonly normalized_macs: readonly string[];
    readonly normalized_ouis: readonly string[];
    readonly address_format_counts: Record<string, number>;
    readonly oui_counts: Record<string, number>;
    readonly entries: readonly MacAddressListEntry[];
    readonly duplicate_entries: readonly MacAddressListDuplicateEntry[];
    readonly invalid_lines: readonly MacAddressListInvalidLine[];
  };
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface ParsedLineValue {
  readonly token: string;
  readonly note: string | null;
}

const SUPPORTED_MAC_TOKEN = /^(?:[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}|[0-9A-Fa-f]{12})(?:\s*,\s*(.+)|\s+(.+))?$/;

function parseLineValueStrict(value: string): ParsedLineValue | null {
  const match = value.match(SUPPORTED_MAC_TOKEN);
  if (!match) {
    return null;
  }

  const tokenEnd = match[0].length - ((match[1] ?? match[2] ?? "").length);
  const token = value.slice(0, tokenEnd).replace(/[\s,]+$/g, "").trim();
  const note = (match[1] ?? match[2] ?? "").trim();

  return {
    token,
    note: note.length > 0 ? note : null,
  };
}

function duplicateEntries(entries: readonly MacAddressListEntry[]): MacAddressListDuplicateEntry[] {
  const firstLines = new Map<string, number>();
  const counts = new Map<string, number>();
  const duplicateLines = new Map<string, number>();

  for (const entry of entries) {
    const key = entry.normalized_mac;
    counts.set(key, (counts.get(key) ?? 0) + 1);

    if (!firstLines.has(key)) {
      firstLines.set(key, entry.line);
    } else if (!duplicateLines.has(key)) {
      duplicateLines.set(key, entry.line);
    }
  }

  return [...counts.entries()]
    .filter(([, count]) => count > 1)
    .map(([normalizedMac, occurrences]) => ({
      normalized_mac: normalizedMac,
      first_line: firstLines.get(normalizedMac) ?? 0,
      duplicate_line: duplicateLines.get(normalizedMac) ?? 0,
      occurrences,
    }))
    .sort((left, right) => left.normalized_mac.localeCompare(right.normalized_mac));
}

export function parseMacAddressLists(input: string): ParseMacAddressListsOutput {
  const text = normalizeInput(input, "parse_mac_address_lists");
  const lineEnding = detectLineEnding(text);
  const lines = splitLines(text);
  const entries: MacAddressListEntry[] = [];
  const invalidLines: MacAddressListInvalidLine[] = [];
  const addressFormatCounts: Record<string, number> = {};
  const ouiCounts: Record<string, number> = {};
  const warnings: string[] = [];
  let blankLineCount = 0;
  let commentLineCount = 0;
  let nonemptyLineCount = 0;
  let inlineCommentCount = 0;

  for (const [index, rawLine] of lines.entries()) {
    const lineNumber = index + 1;
    const trimmedLine = rawLine.trim();

    if (trimmedLine.length === 0) {
      blankLineCount += 1;
      continue;
    }

    if (trimmedLine.startsWith("#")) {
      commentLineCount += 1;
      continue;
    }

    nonemptyLineCount += 1;
    const { value, comment } = stripInlineComment(rawLine);
    if (comment !== null) {
      inlineCommentCount += 1;
    }

    if (value.length === 0) {
      continue;
    }

    const parsedLine = parseLineValueStrict(value);
    if (parsedLine === null) {
      invalidLines.push({
        line: lineNumber,
        value,
        reason: "line must start with one supported 48-bit MAC address token",
      });
      warnings.push(`Line ${lineNumber} is not a supported 48-bit MAC address row.`);
      continue;
    }

    const parsedMac = normalizeMacAddressToken(parsedLine.token);
    if (parsedMac === null) {
      invalidLines.push({
        line: lineNumber,
        value,
        reason: "invalid 48-bit MAC address token",
      });
      warnings.push(`Line ${lineNumber} does not contain a valid 48-bit MAC address.`);
      continue;
    }

    incrementCount(addressFormatCounts, parsedMac.format);
    incrementCount(ouiCounts, parsedMac.normalized_oui);
    entries.push({
      line: lineNumber,
      value,
      normalized_mac: parsedMac.normalized_mac,
      normalized_oui: parsedMac.normalized_oui,
      octets: parsedMac.octets,
      format: parsedMac.format,
      note: parsedLine.note,
      comment,
    });
  }

  if (entries.length === 0) {
    throw new Error("parse_mac_address_lists input did not contain any valid MAC address entries");
  }

  if (lineEnding === "mixed") {
    warnings.push("MAC address list input contains mixed line endings.");
  }

  const duplicates = duplicateEntries(entries);
  const normalizedMacs = entries.map((entry) => entry.normalized_mac);
  const normalizedOuis = [...new Set(entries.map((entry) => entry.normalized_oui))].sort((a, b) =>
    a.localeCompare(b)
  );

  return {
    artifact: {
      id: "artifact_mac_address_list",
      type: "mac_address_list",
    },
    observed: {
      line_ending: lineEnding,
      physical_line_count: lines.length,
      blank_line_count: blankLineCount,
      comment_line_count: commentLineCount,
      nonempty_line_count: nonemptyLineCount,
      inline_comment_count: inlineCommentCount,
      valid_entry_count: entries.length,
      unique_mac_count: new Set(normalizedMacs).size,
      unique_oui_count: normalizedOuis.length,
      malformed_line_count: invalidLines.length,
      duplicate_entry_count: duplicates.length,
      normalized_macs: normalizedMacs,
      normalized_ouis: normalizedOuis,
      address_format_counts: addressFormatCounts,
      oui_counts: ouiCounts,
      entries,
      duplicate_entries: duplicates,
      invalid_lines: invalidLines,
    },
    limitations: [
      "parse_mac_address_lists parses local MAC address text only; it does not identify vendors.",
      "parse_mac_address_lists performs no network, OUI registry, asset inventory, or device enrichment.",
      "Presence in output does not imply ownership, compromise, device identity, or policy violation.",
    ],
    warnings,
  };
}

export const parseMacAddressListsSkill: Skill<string, ParseMacAddressListsOutput> = {
  metadata: {
    name: "parse_mac_address_lists",
    version: "0.1.0",
    category: "parser",
    description:
      "Parse newline-oriented 48-bit MAC address lists into normalized local observations without vendor lookup or asset identity claims.",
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
        "Parses attacker-controlled MAC address list text into structured observations.",
        "Does not perform vendor lookup, asset lookup, network access, persistence, external binary execution, or scoring.",
        "Hosted exposure remains allowlist-only because MAC address lists can disclose internal device inventory or detection policy.",
      ],
    },
  },

  run(input: string) {
    return parseMacAddressLists(input);
  },
};
