export type MacOuiLineEnding = "none" | "lf" | "crlf" | "mixed";
export type MacAddressFormat = "colon" | "hyphen" | "dot" | "bare";

export interface ParsedMacAddressToken {
  readonly value: string;
  readonly normalized_mac: string;
  readonly normalized_oui: string;
  readonly octets: readonly string[];
  readonly format: MacAddressFormat;
}

const HEX_PAIR = /^[0-9A-Fa-f]{2}$/;
const BARE_MAC = /^[0-9A-Fa-f]{12}$/;
const COLON_MAC = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$/;
const HYPHEN_MAC = /^[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}$/;
const DOT_MAC = /^[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}$/;
const BARE_OUI = /^[0-9A-Fa-f]{6}$/;
const COLON_OUI = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){2}$/;
const HYPHEN_OUI = /^[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){2}$/;

export function normalizeInput(input: string, skillName: string): string {
  if (typeof input !== "string") {
    throw new Error(`${skillName} input must be a string`);
  }

  if (input.length === 0 || input.trim().length === 0) {
    throw new Error(`${skillName} input must not be empty`);
  }

  return input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
}

export function detectLineEnding(text: string): MacOuiLineEnding {
  const crlfCount = (text.match(/\r\n/g) ?? []).length;
  const withoutCrLf = text.replace(/\r\n/g, "");
  const lfCount = (withoutCrLf.match(/\n/g) ?? []).length;
  const crCount = (withoutCrLf.match(/\r/g) ?? []).length;

  if (crlfCount === 0 && lfCount === 0 && crCount === 0) {
    return "none";
  }

  if (crlfCount > 0 && lfCount === 0 && crCount === 0) {
    return "crlf";
  }

  if (crlfCount === 0 && lfCount > 0 && crCount === 0) {
    return "lf";
  }

  return "mixed";
}

export function splitLines(text: string): string[] {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
}

export function stripInlineComment(line: string): { value: string; comment: string | null } {
  const commentIndex = line.indexOf("#");
  if (commentIndex === -1) {
    return { value: line.trim(), comment: null };
  }

  return {
    value: line.slice(0, commentIndex).trim(),
    comment: line.slice(commentIndex + 1).trim(),
  };
}

function octetsFromBare(value: string): string[] {
  const lower = value.toLowerCase();
  const octets: string[] = [];
  for (let index = 0; index < lower.length; index += 2) {
    octets.push(lower.slice(index, index + 2));
  }
  return octets;
}

export function normalizedOuiFromOctets(octets: readonly string[]): string {
  return octets.slice(0, 3).join(":");
}

export function assignmentIdFromOui(normalizedOui: string): string {
  return normalizedOui.replace(/:/g, "").toUpperCase();
}

export function normalizeMacAddressToken(value: string): ParsedMacAddressToken | null {
  const trimmed = value.trim();
  let format: MacAddressFormat;
  let octets: string[];

  if (COLON_MAC.test(trimmed)) {
    format = "colon";
    octets = trimmed.toLowerCase().split(":");
  } else if (HYPHEN_MAC.test(trimmed)) {
    format = "hyphen";
    octets = trimmed.toLowerCase().split("-");
  } else if (DOT_MAC.test(trimmed)) {
    format = "dot";
    octets = octetsFromBare(trimmed.replace(/\./g, ""));
  } else if (BARE_MAC.test(trimmed)) {
    format = "bare";
    octets = octetsFromBare(trimmed);
  } else {
    return null;
  }

  if (octets.length !== 6 || !octets.every((octet) => HEX_PAIR.test(octet))) {
    return null;
  }

  const normalizedMac = octets.join(":");

  return {
    value: trimmed,
    normalized_mac: normalizedMac,
    normalized_oui: normalizedOuiFromOctets(octets),
    octets,
    format,
  };
}

export function normalizeOuiToken(value: string): { normalized_oui: string; assignment_id: string } | null {
  const trimmed = value.trim();
  let octets: string[];

  if (COLON_OUI.test(trimmed)) {
    octets = trimmed.toLowerCase().split(":");
  } else if (HYPHEN_OUI.test(trimmed)) {
    octets = trimmed.toLowerCase().split("-");
  } else if (BARE_OUI.test(trimmed)) {
    octets = octetsFromBare(trimmed);
  } else {
    return null;
  }

  if (octets.length !== 3 || !octets.every((octet) => HEX_PAIR.test(octet))) {
    return null;
  }

  const normalizedOui = octets.join(":");
  return {
    normalized_oui: normalizedOui,
    assignment_id: assignmentIdFromOui(normalizedOui),
  };
}

export function incrementCount(counts: Record<string, number>, key: string): void {
  counts[key] = (counts[key] ?? 0) + 1;
}

export function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((a, b) => a.localeCompare(b));
}
