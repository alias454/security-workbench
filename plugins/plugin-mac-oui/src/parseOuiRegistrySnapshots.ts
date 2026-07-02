import type { Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import {
  detectLineEnding,
  incrementCount,
  normalizeInput,
  normalizeOuiToken,
  splitLines,
  stripInlineComment,
  uniqueSorted,
  type MacOuiLineEnding,
} from "./macParsing.js";

export type { MacOuiLineEnding } from "./macParsing.js";

export type OuiRegistrySourceFormat = "ieee_hex" | "ieee_base16" | "delimited" | "bare";

export interface OuiRegistrySnapshotEntry {
  readonly line: number;
  readonly value: string;
  readonly assignment_id: string;
  readonly normalized_oui: string;
  readonly organization: string;
  readonly source_format: OuiRegistrySourceFormat;
  readonly comment: string | null;
}

export interface OuiRegistryDuplicateEntry {
  readonly normalized_oui: string;
  readonly organization: string;
  readonly first_line: number;
  readonly duplicate_line: number;
  readonly occurrences: number;
}

export interface OuiRegistryConflictEntry {
  readonly normalized_oui: string;
  readonly organizations: readonly string[];
  readonly lines: readonly number[];
}

export interface OuiRegistryInvalidLine {
  readonly line: number;
  readonly value: string;
  readonly reason: string;
}

export interface ParseOuiRegistrySnapshotsOutput {
  readonly artifact: {
    readonly id: "artifact_oui_registry_snapshot";
    readonly type: "oui_registry_snapshot";
  };
  readonly observed: {
    readonly line_ending: MacOuiLineEnding;
    readonly physical_line_count: number;
    readonly blank_line_count: number;
    readonly comment_line_count: number;
    readonly nonempty_line_count: number;
    readonly inline_comment_count: number;
    readonly valid_entry_count: number;
    readonly unique_oui_count: number;
    readonly organization_count: number;
    readonly malformed_line_count: number;
    readonly duplicate_assignment_count: number;
    readonly conflicting_assignment_count: number;
    readonly source_format_counts: Record<string, number>;
    readonly entries: readonly OuiRegistrySnapshotEntry[];
    readonly duplicate_entries: readonly OuiRegistryDuplicateEntry[];
    readonly conflicting_entries: readonly OuiRegistryConflictEntry[];
    readonly invalid_lines: readonly OuiRegistryInvalidLine[];
  };
  readonly limitations: readonly string[];
  readonly warnings: readonly string[];
}

interface ParsedOuiLineValue {
  readonly token: string;
  readonly organization: string;
  readonly source_format: OuiRegistrySourceFormat;
}

const IEEE_HEX_ROW = /^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$/i;
const IEEE_BASE16_ROW = /^([0-9A-Fa-f]{6})\s+\(base\s*16\)\s+(.+)$/i;
const DELIMITED_ROW = /^([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){2}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){2})\s*,\s*(.+)$/;
const DELIMITED_SPACE_ROW = /^([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){2}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){2})\s+(.+)$/;
const BARE_ROW = /^([0-9A-Fa-f]{6})\s*,?\s+(.+)$/;

function cleanOrganization(value: string): string {
  return value.trim().replace(/\s+/g, " ");
}

function parseOuiLineValue(value: string): ParsedOuiLineValue | null {
  const trimmed = value.trim();

  const ieeeHex = trimmed.match(IEEE_HEX_ROW);
  if (ieeeHex) {
    return {
      token: ieeeHex[1],
      organization: cleanOrganization(ieeeHex[2]),
      source_format: "ieee_hex",
    };
  }

  const ieeeBase16 = trimmed.match(IEEE_BASE16_ROW);
  if (ieeeBase16) {
    return {
      token: ieeeBase16[1],
      organization: cleanOrganization(ieeeBase16[2]),
      source_format: "ieee_base16",
    };
  }

  const delimited = trimmed.match(DELIMITED_ROW);
  if (delimited) {
    return {
      token: delimited[1],
      organization: cleanOrganization(delimited[2]),
      source_format: "delimited",
    };
  }

  const delimitedSpace = trimmed.match(DELIMITED_SPACE_ROW);
  if (delimitedSpace) {
    return {
      token: delimitedSpace[1],
      organization: cleanOrganization(delimitedSpace[2]),
      source_format: "delimited",
    };
  }

  const bare = trimmed.match(BARE_ROW);
  if (bare) {
    return {
      token: bare[1],
      organization: cleanOrganization(bare[2]),
      source_format: "bare",
    };
  }

  return null;
}

function normalizedOrganization(value: string): string {
  return value.trim().replace(/\s+/g, " ").toLowerCase();
}

function duplicateEntries(entries: readonly OuiRegistrySnapshotEntry[]): OuiRegistryDuplicateEntry[] {
  const firstLines = new Map<string, number>();
  const counts = new Map<string, number>();
  const duplicateLines = new Map<string, number>();
  const organizations = new Map<string, string>();

  for (const entry of entries) {
    const key = `${entry.normalized_oui}\u0000${normalizedOrganization(entry.organization)}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
    organizations.set(key, entry.organization);

    if (!firstLines.has(key)) {
      firstLines.set(key, entry.line);
    } else if (!duplicateLines.has(key)) {
      duplicateLines.set(key, entry.line);
    }
  }

  return [...counts.entries()]
    .filter(([, count]) => count > 1)
    .map(([key, occurrences]) => {
      const [normalizedOui = ""] = key.split("\u0000");
      return {
        normalized_oui: normalizedOui,
        organization: organizations.get(key) ?? "",
        first_line: firstLines.get(key) ?? 0,
        duplicate_line: duplicateLines.get(key) ?? 0,
        occurrences,
      };
    })
    .sort((left, right) => left.normalized_oui.localeCompare(right.normalized_oui));
}

function conflictingEntries(entries: readonly OuiRegistrySnapshotEntry[]): OuiRegistryConflictEntry[] {
  const byOui = new Map<string, OuiRegistrySnapshotEntry[]>();

  for (const entry of entries) {
    const current = byOui.get(entry.normalized_oui) ?? [];
    current.push(entry);
    byOui.set(entry.normalized_oui, current);
  }

  const conflicts: OuiRegistryConflictEntry[] = [];
  for (const [normalizedOui, group] of byOui.entries()) {
    const organizationKeys = new Set(group.map((entry) => normalizedOrganization(entry.organization)));
    if (organizationKeys.size <= 1) {
      continue;
    }

    conflicts.push({
      normalized_oui: normalizedOui,
      organizations: uniqueSorted(group.map((entry) => entry.organization)),
      lines: group.map((entry) => entry.line).sort((left, right) => left - right),
    });
  }

  return conflicts.sort((left, right) => left.normalized_oui.localeCompare(right.normalized_oui));
}

export function parseOuiRegistrySnapshots(input: string): ParseOuiRegistrySnapshotsOutput {
  const text = normalizeInput(input, "parse_oui_registry_snapshots");
  const lineEnding = detectLineEnding(text);
  const lines = splitLines(text);
  const entries: OuiRegistrySnapshotEntry[] = [];
  const invalidLines: OuiRegistryInvalidLine[] = [];
  const sourceFormatCounts: Record<string, number> = {};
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

    const parsedLine = parseOuiLineValue(value);
    if (parsedLine === null || parsedLine.organization.length === 0) {
      invalidLines.push({
        line: lineNumber,
        value,
        reason: "line must contain a supported OUI assignment and organization name",
      });
      warnings.push(`Line ${lineNumber} is not a supported OUI registry row.`);
      continue;
    }

    const parsedOui = normalizeOuiToken(parsedLine.token);
    if (parsedOui === null) {
      invalidLines.push({
        line: lineNumber,
        value,
        reason: "invalid 24-bit OUI assignment token",
      });
      warnings.push(`Line ${lineNumber} does not contain a valid 24-bit OUI assignment.`);
      continue;
    }

    incrementCount(sourceFormatCounts, parsedLine.source_format);
    entries.push({
      line: lineNumber,
      value,
      assignment_id: parsedOui.assignment_id,
      normalized_oui: parsedOui.normalized_oui,
      organization: parsedLine.organization,
      source_format: parsedLine.source_format,
      comment,
    });
  }

  if (entries.length === 0) {
    throw new Error("parse_oui_registry_snapshots input did not contain any valid OUI registry entries");
  }

  if (lineEnding === "mixed") {
    warnings.push("OUI registry snapshot input contains mixed line endings.");
  }

  const duplicates = duplicateEntries(entries);
  const conflicts = conflictingEntries(entries);
  for (const conflict of conflicts) {
    warnings.push(
      `OUI ${conflict.normalized_oui} has conflicting organization names on lines ${conflict.lines.join(", ")}.`
    );
  }

  return {
    artifact: {
      id: "artifact_oui_registry_snapshot",
      type: "oui_registry_snapshot",
    },
    observed: {
      line_ending: lineEnding,
      physical_line_count: lines.length,
      blank_line_count: blankLineCount,
      comment_line_count: commentLineCount,
      nonempty_line_count: nonemptyLineCount,
      inline_comment_count: inlineCommentCount,
      valid_entry_count: entries.length,
      unique_oui_count: new Set(entries.map((entry) => entry.normalized_oui)).size,
      organization_count: new Set(entries.map((entry) => normalizedOrganization(entry.organization))).size,
      malformed_line_count: invalidLines.length,
      duplicate_assignment_count: duplicates.length,
      conflicting_assignment_count: conflicts.length,
      source_format_counts: sourceFormatCounts,
      entries,
      duplicate_entries: duplicates,
      conflicting_entries: conflicts,
      invalid_lines: invalidLines,
    },
    limitations: [
      "parse_oui_registry_snapshots parses user-provided local OUI registry text only; it does not query registry data.",
      "parse_oui_registry_snapshots supports 24-bit OUI assignments and does not model MA-M, MA-S, IAB, CID, or registry lifecycle metadata.",
      "Presence in output does not imply current ownership, device identity, asset inventory, or policy violation.",
    ],
    warnings,
  };
}

export const parseOuiRegistrySnapshotsSkill: Skill<string, ParseOuiRegistrySnapshotsOutput> = {
  metadata: {
    name: "parse_oui_registry_snapshots",
    version: "0.1.0",
    category: "parser",
    description:
      "Parse local 24-bit OUI registry snapshot rows into structured observations without network lookup or device identity claims.",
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
        "Parses attacker-controlled OUI registry snapshot text into structured observations.",
        "Does not perform vendor lookup, network access, persistence, external binary execution, or scoring.",
        "Hosted exposure remains allowlist-only because local registry snapshots can disclose detection policy or internal enrichment data.",
      ],
    },
  },

  run(input: string) {
    return parseOuiRegistrySnapshots(input);
  },
};
