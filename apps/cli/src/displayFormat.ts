import type { DisplaySource, DisplayTreatment, DisplayTrust } from "@security-workbench/schemas";

export interface DisplayRenderOptions {
  readonly unsafe?: boolean;
  readonly maxTitleChars?: number;
  readonly maxLabelChars?: number;
  readonly maxValueChars?: number;
  readonly maxSections?: number;
  readonly maxSummaryRows?: number;
  readonly maxRowsPerSection?: number;
  readonly maxBulletsPerSection?: number;
  readonly maxTableColumns?: number;
  readonly maxTableRows?: number;
  readonly maxRenderedChars?: number;
  readonly maxJsonDepth?: number;
  readonly maxJsonNodes?: number;
  readonly maxArrayItems?: number;
  readonly maxObjectKeys?: number;
  readonly maxStringSanitizeChars?: number;
}

export interface RenderedOutputView {
  readonly lines: string[];
  readonly warnings: string[];
}

export type DisplayRenderAttempt =
  | { readonly status: "absent"; readonly warnings: string[] }
  | { readonly status: "invalid"; readonly warnings: string[] }
  | { readonly status: "rendered"; readonly lines: string[]; readonly warnings: string[] };

interface NormalizedDisplayText {
  readonly value: string;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
  readonly treatment?: DisplayTreatment;
}

type NormalizedDisplayValue = string | number | boolean | null | NormalizedDisplayText;

interface NormalizedDisplayRow {
  readonly label: string;
  readonly value: NormalizedDisplayValue;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
}

interface NormalizedDisplayTable {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly NormalizedDisplayValue[])[];
  readonly maxRows?: number;
}

interface NormalizedDisplaySection {
  readonly title: string;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
  readonly rows?: readonly NormalizedDisplayRow[];
  readonly bullets?: readonly NormalizedDisplayValue[];
  readonly table?: NormalizedDisplayTable;
}

interface NormalizedDisplayModel {
  readonly version: 1;
  readonly title?: string;
  readonly summary?: readonly NormalizedDisplayRow[];
  readonly sections?: readonly NormalizedDisplaySection[];
}

interface DisplayValidationResult {
  readonly ok: boolean;
  readonly value?: NormalizedDisplayModel;
  readonly warnings: string[];
}

const DEFAULT_LIMITS = {
  maxTitleChars: 120,
  maxLabelChars: 80,
  maxValueChars: 2_000,
  maxSections: 12,
  maxSummaryRows: 24,
  maxRowsPerSection: 40,
  maxBulletsPerSection: 40,
  maxTableColumns: 8,
  maxTableRows: 25,
  maxRenderedChars: 30_000,
  maxJsonDepth: 32,
  maxJsonNodes: 20_000,
  maxArrayItems: 1_000,
  maxObjectKeys: 1_000,
  maxStringSanitizeChars: 64 * 1024,
} as const;

const STRUCTURED_SECTION_KEYS = ["artifact", "observed"] as const;
const STRUCTURED_LIST_KEYS = ["signals", "evidence", "limitations", "warnings", "errors", "summary"] as const;
const NESTED_LIST_SECTION_KEYS = new Set<string>(["limitations", "warnings", "errors"]);

const DISPLAY_SOURCE_VALUES: readonly DisplaySource[] = ["runtime", "plugin", "artifact", "derived"];
const DISPLAY_TRUST_VALUES: readonly DisplayTrust[] = [
  "trusted_runtime",
  "plugin_generated",
  "artifact_derived",
  "untrusted_artifact_content",
];
const DISPLAY_TREATMENT_VALUES: readonly DisplayTreatment[] = [
  "plain",
  "quoted",
  "defanged",
  "redacted",
  "code",
  "metadata",
];

const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const IPV4_PATTERN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const DOMAIN_PATTERN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi;
const AWS_ACCESS_KEY_PATTERN = /\bA(?:KIA|SIA)[A-Z0-9]{16}\b/g;
const GITHUB_TOKEN_PATTERN = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi;
const AUTHORIZATION_HEADER_PATTERN = /\b(Authorization\s*:\s*)([^\n\r]+)/gi;
const COOKIE_HEADER_PATTERN = /\b(Cookie\s*:\s*)([^\n\r]+)/gi;
const PASSWORD_FIELD_PATTERN = /\b(password|passwd|pwd|api[_-]?key|secret|token)(\s*[:=]\s*)([^\s,;}\]]+)/gi;
const URL_CREDENTIAL_PATTERN = /\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@:]+):([^\s/@]+)@/gi;
const PRIVATE_KEY_PATTERN = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;


function resolvedLimits(options: DisplayRenderOptions): Required<DisplayRenderOptions> {
  return {
    unsafe: options.unsafe === true,
    maxTitleChars: options.maxTitleChars ?? DEFAULT_LIMITS.maxTitleChars,
    maxLabelChars: options.maxLabelChars ?? DEFAULT_LIMITS.maxLabelChars,
    maxValueChars: options.maxValueChars ?? DEFAULT_LIMITS.maxValueChars,
    maxSections: options.maxSections ?? DEFAULT_LIMITS.maxSections,
    maxSummaryRows: options.maxSummaryRows ?? DEFAULT_LIMITS.maxSummaryRows,
    maxRowsPerSection: options.maxRowsPerSection ?? DEFAULT_LIMITS.maxRowsPerSection,
    maxBulletsPerSection: options.maxBulletsPerSection ?? DEFAULT_LIMITS.maxBulletsPerSection,
    maxTableColumns: options.maxTableColumns ?? DEFAULT_LIMITS.maxTableColumns,
    maxTableRows: options.maxTableRows ?? DEFAULT_LIMITS.maxTableRows,
    maxRenderedChars: options.maxRenderedChars ?? DEFAULT_LIMITS.maxRenderedChars,
    maxJsonDepth: options.maxJsonDepth ?? DEFAULT_LIMITS.maxJsonDepth,
    maxJsonNodes: options.maxJsonNodes ?? DEFAULT_LIMITS.maxJsonNodes,
    maxArrayItems: options.maxArrayItems ?? DEFAULT_LIMITS.maxArrayItems,
    maxObjectKeys: options.maxObjectKeys ?? DEFAULT_LIMITS.maxObjectKeys,
    maxStringSanitizeChars: options.maxStringSanitizeChars ?? DEFAULT_LIMITS.maxStringSanitizeChars,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function replaceDots(value: string): string {
  return value.replace(/\./g, "[.]");
}

function defangIocLikeText(value: string): string {
  let output = value
    .replace(/\bhttps:\/\//gi, "hxxps://")
    .replace(/\bhttp:\/\//gi, "hxxp://");

  output = output.replace(EMAIL_PATTERN, (match) => replaceDots(match.replace("@", "[@]")));
  output = output.replace(IPV4_PATTERN, (match) => replaceDots(match));
  output = output.replace(DOMAIN_PATTERN, (match) => replaceDots(match));

  return output;
}

function stripControlSequences(input: string): string {
  return input
    .replace(/\x1B\][\s\S]*?(?:\x07|\x1B\\)/g, "")
    .replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, "");
}

function redactText(input: string): string {
  return input
    .replace(PRIVATE_KEY_PATTERN, "[REDACTED_PRIVATE_KEY]")
    .replace(URL_CREDENTIAL_PATTERN, "$1[REDACTED]@")
    .replace(AUTHORIZATION_HEADER_PATTERN, "$1[REDACTED]")
    .replace(COOKIE_HEADER_PATTERN, "$1[REDACTED]")
    .replace(BEARER_PATTERN, "Bearer [REDACTED]")
    .replace(GITHUB_TOKEN_PATTERN, "[REDACTED_GITHUB_TOKEN]")
    .replace(AWS_ACCESS_KEY_PATTERN, "[REDACTED_AWS_ACCESS_KEY]")
    .replace(PASSWORD_FIELD_PATTERN, "$1$2[REDACTED]");
}

function truncate(value: string, maxChars: number): string {
  if (value.length <= maxChars) {
    return value;
  }

  const suffix = "... [truncated]";
  return `${value.slice(0, Math.max(0, maxChars - suffix.length))}${suffix}`;
}

function singleLine(value: string): string {
  return value.replace(/\n+/g, "\\n");
}

export function safeDisplayString(value: unknown, options: DisplayRenderOptions = {}): string {
  const limits = resolvedLimits(options);
  const stringValue = typeof value === "string" ? value : String(value);
  const sanitizeLimit = Math.max(1, limits.maxStringSanitizeChars);
  const preTruncated = stringValue.length > sanitizeLimit;
  const boundedValue = preTruncated ? stringValue.slice(0, sanitizeLimit) : stringValue;
  const stripped = stripControlSequences(boundedValue).replace(/\r\n?/g, "\n");
  const redacted = redactText(stripped);
  const defanged = limits.unsafe ? redacted : defangIocLikeText(redacted);
  const marked = preTruncated ? `${defanged}\n[truncated before display sanitization]` : defanged;

  return truncate(marked, limits.maxValueChars);
}

function safeLabel(value: unknown, options: DisplayRenderOptions): string {
  const limits = resolvedLimits(options);
  return truncate(singleLine(safeDisplayString(value, options)), limits.maxLabelChars);
}

function titleCaseKey(key: string): string {
  const label = key.replace(/[_-]+/g, " ");
  return label.length > 0 ? `${label[0]?.toUpperCase() ?? ""}${label.slice(1)}` : label;
}

function primitiveDisplayValue(value: unknown): string | undefined {
  if (value === null) {
    return "null";
  }

  if (["string", "number", "boolean"].includes(typeof value)) {
    return String(value);
  }

  return undefined;
}

function safeEnumValue<T extends string>(
  value: unknown,
  allowed: readonly T[],
  field: string,
  warnings: string[],
): T | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value === "string" && allowed.includes(value as T)) {
    return value as T;
  }

  warnings.push(`Display ${field} value was invalid and ignored.`);
  return undefined;
}

function normalizeDisplayText(
  value: unknown,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplayText | undefined {
  if (!isRecord(value) || typeof value.value !== "string") {
    return undefined;
  }

  return {
    value: safeDisplayString(value.value, options),
    source: safeEnumValue(value.source, DISPLAY_SOURCE_VALUES, "source", warnings),
    trust: safeEnumValue(value.trust, DISPLAY_TRUST_VALUES, "trust", warnings),
    treatment: safeEnumValue(value.treatment, DISPLAY_TREATMENT_VALUES, "treatment", warnings),
  };
}

function normalizeDisplayValue(
  value: unknown,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplayValue | undefined {
  const primitive = primitiveDisplayValue(value);
  if (primitive !== undefined) {
    return typeof value === "string" ? safeDisplayString(value, options) : (value as number | boolean | null);
  }

  return normalizeDisplayText(value, options, warnings);
}

function normalizeRows(
  value: unknown,
  maxRows: number,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplayRow[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    warnings.push("Display rows were invalid and ignored.");
    return undefined;
  }

  const rows: NormalizedDisplayRow[] = [];
  for (const entry of value.slice(0, maxRows)) {
    if (!isRecord(entry) || typeof entry.label !== "string") {
      warnings.push("Display row was invalid and ignored.");
      continue;
    }

    const normalizedValue = normalizeDisplayValue(entry.value, options, warnings);
    if (normalizedValue === undefined) {
      warnings.push(`Display row '${safeLabel(entry.label, options)}' had an unsupported value and was ignored.`);
      continue;
    }

    rows.push({
      label: safeLabel(entry.label, options),
      value: normalizedValue,
      source: safeEnumValue(entry.source, DISPLAY_SOURCE_VALUES, "row source", warnings),
      trust: safeEnumValue(entry.trust, DISPLAY_TRUST_VALUES, "row trust", warnings),
    });
  }

  if (value.length > maxRows) {
    warnings.push(`Display rows were truncated from ${value.length} to ${maxRows}.`);
  }

  return rows;
}

function normalizeBullets(
  value: unknown,
  maxBullets: number,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplayValue[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    warnings.push("Display bullets were invalid and ignored.");
    return undefined;
  }

  const bullets: NormalizedDisplayValue[] = [];
  for (const entry of value.slice(0, maxBullets)) {
    const normalizedValue = normalizeDisplayValue(entry, options, warnings);
    if (normalizedValue === undefined) {
      warnings.push("Display bullet had an unsupported value and was ignored.");
      continue;
    }

    bullets.push(normalizedValue);
  }

  if (value.length > maxBullets) {
    warnings.push(`Display bullets were truncated from ${value.length} to ${maxBullets}.`);
  }

  return bullets;
}

function normalizeTable(
  value: unknown,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplayTable | undefined {
  if (value === undefined) {
    return undefined;
  }

  const limits = resolvedLimits(options);
  if (!isRecord(value) || !Array.isArray(value.columns) || !Array.isArray(value.rows)) {
    warnings.push("Display table was invalid and ignored.");
    return undefined;
  }

  const rawColumns = value.columns.filter((entry): entry is string => typeof entry === "string");
  const columns = rawColumns.slice(0, limits.maxTableColumns).map((entry) => safeLabel(entry, options));

  if (columns.length === 0) {
    warnings.push("Display table had no valid columns and was ignored.");
    return undefined;
  }

  if (value.columns.length > columns.length) {
    warnings.push(`Display table columns were truncated from ${value.columns.length} to ${columns.length}.`);
  }

  const requestedMaxRows = typeof value.maxRows === "number" && Number.isFinite(value.maxRows)
    ? Math.max(0, Math.floor(value.maxRows))
    : limits.maxTableRows;
  const maxRows = Math.min(requestedMaxRows, limits.maxTableRows);

  const rows: NormalizedDisplayValue[][] = [];
  for (const rawRow of value.rows.slice(0, maxRows)) {
    if (!Array.isArray(rawRow)) {
      warnings.push("Display table row was invalid and ignored.");
      continue;
    }

    const normalizedRow: NormalizedDisplayValue[] = [];
    for (const cell of rawRow.slice(0, columns.length)) {
      const normalizedValue = normalizeDisplayValue(cell, options, warnings);
      normalizedRow.push(normalizedValue ?? "[unsupported]");
    }

    while (normalizedRow.length < columns.length) {
      normalizedRow.push("");
    }

    rows.push(normalizedRow);
  }

  if (value.rows.length > maxRows) {
    warnings.push(`Display table rows were truncated from ${value.rows.length} to ${maxRows}.`);
  }

  return { columns, rows, maxRows };
}

function normalizeSections(
  value: unknown,
  options: DisplayRenderOptions,
  warnings: string[],
): NormalizedDisplaySection[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  const limits = resolvedLimits(options);
  if (!Array.isArray(value)) {
    warnings.push("Display sections were invalid and ignored.");
    return undefined;
  }

  const sections: NormalizedDisplaySection[] = [];
  for (const entry of value.slice(0, limits.maxSections)) {
    if (!isRecord(entry) || typeof entry.title !== "string") {
      warnings.push("Display section was invalid and ignored.");
      continue;
    }

    sections.push({
      title: safeLabel(entry.title, options),
      source: safeEnumValue(entry.source, DISPLAY_SOURCE_VALUES, "section source", warnings),
      trust: safeEnumValue(entry.trust, DISPLAY_TRUST_VALUES, "section trust", warnings),
      rows: normalizeRows(entry.rows, limits.maxRowsPerSection, options, warnings),
      bullets: normalizeBullets(entry.bullets, limits.maxBulletsPerSection, options, warnings),
      table: normalizeTable(entry.table, options, warnings),
    });
  }

  if (value.length > limits.maxSections) {
    warnings.push(`Display sections were truncated from ${value.length} to ${limits.maxSections}.`);
  }

  return sections;
}

function validateDisplayModel(input: unknown, options: DisplayRenderOptions): DisplayValidationResult {
  const warnings: string[] = [];
  const limits = resolvedLimits(options);

  if (!isRecord(input)) {
    return { ok: false, warnings: ["Display model was invalid; using fallback output rendering."] };
  }

  if (input.version !== 1) {
    return { ok: false, warnings: ["Display model version was unsupported; using fallback output rendering."] };
  }

  const title = typeof input.title === "string"
    ? truncate(safeLabel(input.title, options), limits.maxTitleChars)
    : undefined;

  if (input.title !== undefined && typeof input.title !== "string") {
    warnings.push("Display title was invalid and ignored.");
  }

  const display: NormalizedDisplayModel = {
    version: 1,
    title,
    summary: normalizeRows(input.summary, limits.maxSummaryRows, options, warnings),
    sections: normalizeSections(input.sections, options, warnings),
  };

  return { ok: true, value: display, warnings };
}


function isNormalizedDisplayText(value: NormalizedDisplayValue): value is NormalizedDisplayText {
  return isRecord(value) && typeof value.value === "string";
}

function displayTrustPrefix(value: NormalizedDisplayText): string | undefined {
  if (value.trust === "untrusted_artifact_content") {
    return "[untrusted artifact content]";
  }

  if (value.trust === "artifact_derived") {
    return "[artifact-derived]";
  }

  return undefined;
}

function formatDisplayValue(value: NormalizedDisplayValue): string {
  if (!isNormalizedDisplayText(value)) {
    return singleLine(String(value));
  }

  const prefix = displayTrustPrefix(value);
  const renderedValue = singleLine(value.value);
  const quoted = value.treatment === "quoted" || value.trust === "untrusted_artifact_content"
    ? `"${renderedValue.replace(/"/g, '\\"')}"`
    : renderedValue;

  return prefix ? `${prefix} ${quoted}` : quoted;
}

function section(title: string, body: readonly string[]): string[] {
  return [title, "-".repeat(title.length), ...body];
}

function renderRows(rows: readonly NormalizedDisplayRow[] | undefined): string[] {
  if (!rows || rows.length === 0) {
    return [];
  }

  return rows.map((row) => `${row.label}: ${formatDisplayValue(row.value)}`);
}

function renderBullets(bullets: readonly NormalizedDisplayValue[] | undefined): string[] {
  if (!bullets || bullets.length === 0) {
    return [];
  }

  return bullets.map((bullet) => `- ${formatDisplayValue(bullet)}`);
}

function renderTable(table: NormalizedDisplayTable | undefined): string[] {
  if (!table || table.columns.length === 0) {
    return [];
  }

  const lines: string[] = [table.columns.join(" | "), table.columns.map(() => "---").join(" | ")];
  for (const row of table.rows) {
    lines.push(row.map((cell) => formatDisplayValue(cell)).join(" | "));
  }

  return lines;
}

function capRenderedLines(lines: readonly string[], warnings: string[], options: DisplayRenderOptions): string[] {
  const limits = resolvedLimits(options);
  const capped: string[] = [];
  let size = 0;

  for (const line of lines) {
    const nextSize = size + line.length + 1;
    if (nextSize > limits.maxRenderedChars) {
      capped.push("... [rendered output truncated]");
      warnings.push(`Rendered output exceeded ${limits.maxRenderedChars} characters and was truncated.`);
      return capped;
    }

    capped.push(line);
    size = nextSize;
  }

  return capped;
}

function renderDisplayModel(display: NormalizedDisplayModel, options: DisplayRenderOptions, warnings: string[]): string[] {
  const lines: string[] = [];

  if (display.title) {
    lines.push(...section(display.title, []));
  }

  const summary = renderRows(display.summary);
  if (summary.length > 0) {
    if (lines.length > 0) {
      lines.push(...summary);
    } else {
      lines.push(...section("Summary", summary));
    }
  }

  for (const displaySection of display.sections ?? []) {
    const body = [
      ...renderRows(displaySection.rows),
      ...renderBullets(displaySection.bullets),
      ...renderTable(displaySection.table),
    ];

    if (body.length > 0) {
      if (lines.length > 0) {
        lines.push("");
      }

      const title = displaySection.trust === "untrusted_artifact_content"
        ? `${displaySection.title} (untrusted artifact content)`
        : displaySection.title;
      lines.push(...section(title, body));
    }
  }

  return capRenderedLines(lines.length > 0 ? lines : ["(empty display model)"], warnings, options);
}

function outputDisplayValue(output: unknown): unknown {
  return isRecord(output) ? output.display : undefined;
}

export function renderOutputDisplayFromOutput(output: unknown, options: DisplayRenderOptions = {}): DisplayRenderAttempt {
  const display = outputDisplayValue(output);

  if (display === undefined) {
    return { status: "absent", warnings: [] };
  }

  const validation = validateDisplayModel(display, options);
  if (!validation.ok || !validation.value) {
    return { status: "invalid", warnings: validation.warnings };
  }

  const warnings = [...validation.warnings];
  return {
    status: "rendered",
    lines: renderDisplayModel(validation.value, options, warnings),
    warnings,
  };
}

function withoutDisplay(value: unknown): unknown {
  if (!isRecord(value) || !("display" in value)) {
    return value;
  }

  const { display: _display, ...rest } = value;
  return rest;
}

function objectEntriesWithoutDisplay(value: Record<string, unknown>): [string, unknown][] {
  return Object.entries(value).filter(([key]) => key !== "display");
}

function isPrimitiveSummaryValue(value: unknown): boolean {
  return primitiveDisplayValue(value) !== undefined;
}

function summarizePrimitiveArray(value: readonly unknown[], options: DisplayRenderOptions): string | undefined {
  if (!value.every(isPrimitiveSummaryValue)) {
    return undefined;
  }

  if (value.length === 0) {
    return "0 items";
  }

  const limits = resolvedLimits(options);
  const shown = value.slice(0, 8).map((entry) => safeDisplayString(primitiveDisplayValue(entry) ?? "", options));
  const suffix = value.length > shown.length ? `; +${value.length - shown.length} more` : "";
  return truncate(`${shown.join("; ")}${suffix}`, limits.maxValueChars);
}

function summarizeArray(value: readonly unknown[], options: DisplayRenderOptions): string[] {
  if (value.length === 0) {
    return [];
  }

  const limits = resolvedLimits(options);
  const shown = value.slice(0, limits.maxTableRows);
  const lines = shown.map((entry) => `- ${singleLine(summarizeValue(entry, options))}`);

  if (value.length > shown.length) {
    lines.push(`+${value.length - shown.length} more`);
  }

  return lines;
}

function countMapSummary(entries: readonly [string, unknown][], options: DisplayRenderOptions): string | undefined {
  if (entries.length === 0 || !entries.every(([, entry]) => typeof entry === "number")) {
    return undefined;
  }

  return entries
    .slice(0, 8)
    .map(([key, entry]) => `${safeDisplayString(key, options)}: ${safeDisplayString(entry, options)}`)
    .join("; ");
}

function summarizeRecord(value: Record<string, unknown>, options: DisplayRenderOptions): string {
  const entries = objectEntriesWithoutDisplay(value);
  const countMap = countMapSummary(entries, options);
  if (countMap !== undefined) {
    return countMap;
  }

  const preferred = [
    "severity",
    "level",
    "type",
    "signal_type",
    "signalType",
    "rule_id",
    "ruleId",
    "name",
    "id",
    "title",
    "summary",
    "message",
    "description",
    "normalized_url",
    "normalized_value",
    "indicator_type",
  ];
  const parts: string[] = [];

  for (const key of preferred) {
    const entry = value[key];
    const primitive = primitiveDisplayValue(entry);
    if (primitive !== undefined) {
      parts.push(`${titleCaseKey(key)}: ${safeDisplayString(primitive, options)}`);
    }
  }

  if (parts.length > 0) {
    return parts.join("; ");
  }

  return entries
    .slice(0, 4)
    .map(([key, entry]) => `${titleCaseKey(key)}: ${summarizeValue(entry, options)}`)
    .join("; ") || "{}";
}

function summarizeValue(value: unknown, options: DisplayRenderOptions): string {
  const primitive = primitiveDisplayValue(value);
  if (primitive !== undefined) {
    return safeDisplayString(primitive, options);
  }

  if (Array.isArray(value)) {
    return summarizePrimitiveArray(value, options) ?? `${value.length} item${value.length === 1 ? "" : "s"}`;
  }

  if (isRecord(value)) {
    return summarizeRecord(value, options);
  }

  return safeDisplayString(String(value), options);
}

function renderObjectSectionBody(value: Record<string, unknown>, options: DisplayRenderOptions): string[] {
  const entries = objectEntriesWithoutDisplay(value).filter(([key]) => !NESTED_LIST_SECTION_KEYS.has(key));
  if (entries.length === 0) {
    return ["(empty)"];
  }

  const lines = entries.slice(0, 40).map(([key, entry]) => `${titleCaseKey(key)}: ${summarizeValue(entry, options)}`);
  if (entries.length > lines.length) {
    lines.push(`+${entries.length - lines.length} more`);
  }

  return lines;
}

function appendSection(lines: string[], title: string, body: readonly string[]): void {
  if (body.length === 0) {
    return;
  }

  if (lines.length > 0) {
    lines.push("");
  }

  lines.push(...section(title, body));
}

function appendNestedListSections(lines: string[], parent: Record<string, unknown>, options: DisplayRenderOptions): void {
  for (const key of NESTED_LIST_SECTION_KEYS) {
    const entry = parent[key];
    if (!Array.isArray(entry)) {
      continue;
    }

    appendSection(lines, titleCaseKey(key), summarizeArray(entry, options));
  }
}

function renderCommonStructuredOutput(output: unknown, options: DisplayRenderOptions): string[] | undefined {
  const value = withoutDisplay(output);
  if (!isRecord(value)) {
    return undefined;
  }

  const lines: string[] = [];
  const renderedKeys = new Set<string>();

  for (const key of STRUCTURED_SECTION_KEYS) {
    const entry = value[key];
    if (isRecord(entry)) {
      appendSection(lines, titleCaseKey(key), renderObjectSectionBody(entry, options));
      appendNestedListSections(lines, entry, options);
      renderedKeys.add(key);
    }
  }

  for (const key of STRUCTURED_LIST_KEYS) {
    const entry = value[key];
    if (Array.isArray(entry)) {
      const body = summarizeArray(entry, options);
      if (body.length === 0) {
        renderedKeys.add(key);
        continue;
      }

      appendSection(lines, titleCaseKey(key), body);
      renderedKeys.add(key);
    }
  }

  for (const [key, entry] of objectEntriesWithoutDisplay(value)) {
    if (renderedKeys.has(key) || !Array.isArray(entry)) {
      continue;
    }

    const body = summarizeArray(entry, options);
    if (body.length === 0) {
      continue;
    }

    appendSection(lines, titleCaseKey(key), body);
  }

  return lines.length > 0 ? lines : undefined;
}

export function renderFlatKeyValueOutput(output: unknown, options: DisplayRenderOptions = {}): string[] | undefined {
  const value = withoutDisplay(output);
  if (!isRecord(value)) {
    return undefined;
  }

  const entries = objectEntriesWithoutDisplay(value);
  if (entries.length === 0) {
    return undefined;
  }

  if (!entries.every(([, entry]) => primitiveDisplayValue(entry) !== undefined)) {
    return undefined;
  }

  return entries.map(([key, entry]) => `${titleCaseKey(key)}: ${summarizeValue(entry, options)}`);
}

interface SafeJsonState {
  nodes: number;
  readonly ancestors: WeakSet<object>;
}

function safeJson(
  value: unknown,
  options: DisplayRenderOptions,
  state: SafeJsonState = { nodes: 0, ancestors: new WeakSet<object>() },
  depth = 0,
): unknown {
  const limits = resolvedLimits(options);

  if (typeof value === "string") {
    return safeDisplayString(value, options);
  }

  if (value === null || typeof value !== "object") {
    return value;
  }

  if (depth >= limits.maxJsonDepth) {
    return "[DISPLAY_DEPTH_LIMIT]";
  }

  if (state.nodes >= limits.maxJsonNodes) {
    return "[DISPLAY_NODE_LIMIT]";
  }

  state.nodes += 1;

  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      return "[CIRCULAR]";
    }

    state.ancestors.add(value);
    try {
      const entries = value
        .slice(0, limits.maxArrayItems)
        .map((entry) => safeJson(entry, options, state, depth + 1));

      if (value.length > limits.maxArrayItems) {
        entries.push("[DISPLAY_ARRAY_LIMIT]");
      }

      return entries;
    } finally {
      state.ancestors.delete(value);
    }
  }

  if (isRecord(value)) {
    if (state.ancestors.has(value)) {
      return "[CIRCULAR]";
    }

    state.ancestors.add(value);
    try {
      const entries = objectEntriesWithoutDisplay(value).slice(0, limits.maxObjectKeys);
      const rendered = Object.fromEntries(entries.map(([key, entry]) => [key, safeJson(entry, options, state, depth + 1)]));

      if (objectEntriesWithoutDisplay(value).length > limits.maxObjectKeys) {
        rendered.__display_limit__ = "[DISPLAY_OBJECT_KEY_LIMIT]";
      }

      return rendered;
    } finally {
      state.ancestors.delete(value);
    }
  }

  return value;
}

export function renderCompactJson(output: unknown, options: DisplayRenderOptions = {}): string[] {
  const value = withoutDisplay(output);

  if (value === undefined) {
    return ["(none)"];
  }

  if (typeof value === "string") {
    return [safeDisplayString(value, options)];
  }

  if (isRecord(value) && objectEntriesWithoutDisplay(value).length === 0) {
    return ["(no renderable output outside display)"];
  }

  const rendered = JSON.stringify(safeJson(value, options), null, 2);
  return [rendered ?? "null"];
}

export function renderGenericOutputView(output: unknown, options: DisplayRenderOptions = {}): RenderedOutputView {
  const warnings: string[] = [];
  const lines =
    renderCommonStructuredOutput(output, options) ??
    renderFlatKeyValueOutput(output, options) ??
    renderCompactJson(output, options);

  return { lines: capRenderedLines(lines, warnings, options), warnings };
}
