type JsonLike =
  | string
  | number
  | boolean
  | null
  | JsonLike[]
  | { [key: string]: JsonLike };

const REDACTED = "[REDACTED]";

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    // nosemgrep: semgrep-rules.generic.secrets.gitleaks.private-key -- synthetic replacement text used by redaction tests, not a private key
    "-----BEGIN REDACTED PRIVATE KEY-----\n[REDACTED]\n-----END REDACTED PRIVATE KEY-----",
  ],
  [/\bAKIA[0-9A-Z]{16}\b/g, REDACTED],
  [/\bASIA[0-9A-Z]{16}\b/g, REDACTED],
  [/\bgh[pousr]_[A-Za-z0-9_]{20,255}\b/g, REDACTED],
  [/\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g, REDACTED],
  [
    /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g,
    REDACTED,
  ],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{10,}\b/gi, "Bearer [REDACTED]"],
];

export function redactUrlCredentials(input: string): string {
  return input.replace(
    /\b([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+)(?::([^/@\s]*))?@/gi,
    "$1[REDACTED]@"
  );
}

export function redactString(input: string): string {
  let redacted = redactUrlCredentials(input);

  for (const [pattern, replacement] of SECRET_PATTERNS) {
    redacted = redacted.replace(pattern, replacement);
  }

  return redacted;
}


const SENSITIVE_REDACTION_KEYS = new Set([
  "password",
  "passwd",
  "pwd",
  "secret",
  "token",
  "accesstoken",
  "refreshtoken",
  "apikey",
  "authorization",
  "auth",
  "credential",
  "credentials",
  "privatekey",
  "clientsecret",
  "session",
  "cookie",
  "setcookie",
]);

function normalizeRedactionKey(key: string): string {
  return key.trim().replace(/[\s_-]/g, "").toLowerCase();
}

export function isSensitiveRedactionKey(key: string): boolean {
  return SENSITIVE_REDACTION_KEYS.has(normalizeRedactionKey(key));
}

const CIRCULAR_REFERENCE = "[CIRCULAR]";
const REDACTION_DEPTH_LIMIT = "[REDACTION_DEPTH_LIMIT]";
const REDACTION_NODE_LIMIT = "[REDACTION_NODE_LIMIT]";
const REDACTION_ARRAY_LIMIT = "[REDACTION_ARRAY_LIMIT]";
const REDACTION_OBJECT_KEY_LIMIT = "[REDACTION_OBJECT_KEY_LIMIT]";
const REDACTION_STRING_LIMIT = "[REDACTION_STRING_LIMIT]";
const DUPLICATE_REFERENCE = "[DUPLICATE_REFERENCE]";
const MAX_REDACTION_DEPTH = 32;
const MAX_REDACTION_NODES = 50_000;
const MAX_REDACTION_ARRAY_ITEMS = 5_000;
const MAX_REDACTION_OBJECT_KEYS = 5_000;
const MAX_REDACTION_STRING_CHARS = 1_000_000;

interface RedactionState {
  nodes: number;
  readonly ancestors: WeakSet<object>;
  readonly seen: WeakSet<object>;
}

function redactBoundedString(value: string): string {
  if (value.length <= MAX_REDACTION_STRING_CHARS) {
    return redactString(value);
  }

  return `${redactString(value.slice(0, MAX_REDACTION_STRING_CHARS))} ${REDACTION_STRING_LIMIT}`;
}

function redactValueInternal<T>(
  value: T,
  depth: number,
  state: RedactionState
): T {
  if (typeof value === "string") {
    return redactBoundedString(value) as T;
  }

  if (value === null || typeof value !== "object") {
    return value;
  }

  if (depth >= MAX_REDACTION_DEPTH) {
    return REDACTION_DEPTH_LIMIT as T;
  }

  if (state.nodes >= MAX_REDACTION_NODES) {
    return REDACTION_NODE_LIMIT as T;
  }

  state.nodes += 1;
  const objectValue = value as object;

  if (state.ancestors.has(objectValue)) {
    return CIRCULAR_REFERENCE as T;
  }

  if (state.seen.has(objectValue)) {
    return DUPLICATE_REFERENCE as T;
  }

  state.seen.add(objectValue);
  state.ancestors.add(objectValue);

  try {
    if (Array.isArray(value)) {
      const redactedArray = value
        .slice(0, MAX_REDACTION_ARRAY_ITEMS)
        .map((item) => redactValueInternal(item, depth + 1, state));

      if (value.length > MAX_REDACTION_ARRAY_ITEMS) {
        redactedArray.push(REDACTION_ARRAY_LIMIT);
      }

      return redactedArray as T;
    }

    const entries = Object.entries(value as Record<string, unknown>).slice(0, MAX_REDACTION_OBJECT_KEYS);
    const redactedObject = Object.fromEntries(
      entries.map(([key, nestedValue]) => [
        key,
        isSensitiveRedactionKey(key)
          ? REDACTED
          : redactValueInternal(nestedValue, depth + 1, state),
      ]),
    ) as Record<string, unknown>;

    if (Object.keys(value as Record<string, unknown>).length > MAX_REDACTION_OBJECT_KEYS) {
      redactedObject.__redaction_limit__ = REDACTION_OBJECT_KEY_LIMIT;
    }

    return redactedObject as T;
  } finally {
    state.ancestors.delete(objectValue);
  }
}

export function redactValue<T>(value: T): T {
  return redactValueInternal(value, 0, { nodes: 0, ancestors: new WeakSet<object>(), seen: new WeakSet<object>() });
}

export function toRedactedJson(value: unknown): JsonLike {
  return redactValue(value) as JsonLike;
}
