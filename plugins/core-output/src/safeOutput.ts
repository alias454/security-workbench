const MARKDOWN_CONTROL_PATTERN = /[\\`*_{}[\]()#+.!|-]/g;
const MAX_SAFE_STRINGIFY_DEPTH = 64;
const MAX_SAFE_STRINGIFY_NODES = 50_000;
const MAX_SAFE_STRINGIFY_ARRAY_ITEMS = 10_000;
const MAX_SAFE_STRINGIFY_OBJECT_KEYS = 10_000;

export function markdownEscape(value: string): string {
  const htmlEscaped = value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  return htmlEscaped.replace(MARKDOWN_CONTROL_PATTERN, "\\$&");
}

type SafeStringifyState = {
  readonly seen: WeakSet<object>;
  readonly ancestors: WeakSet<object>;
  nodes: number;
};

export function safeStringify(value: unknown): string {
  const state: SafeStringifyState = {
    seen: new WeakSet<object>(),
    ancestors: new WeakSet<object>(),
    nodes: 0,
  };

  const normalized = normalizeForJson(value === undefined ? null : value, state, 0);
  return JSON.stringify(normalized, null, 2) ?? "null";
}

function normalizeForJson(value: unknown, state: SafeStringifyState, depth: number): unknown {
  if (value === null) {
    return null;
  }

  if (typeof value === "bigint") {
    return String(value);
  }

  const valueType = typeof value;

  if (valueType !== "object") {
    return value;
  }

  const objectValue = value as object;

  if (state.ancestors.has(objectValue)) {
    return "[CIRCULAR]";
  }

  if (state.seen.has(objectValue)) {
    return "[DUPLICATE_REFERENCE]";
  }

  if (depth >= MAX_SAFE_STRINGIFY_DEPTH) {
    return "[MAX_DEPTH]";
  }

  if (state.nodes >= MAX_SAFE_STRINGIFY_NODES) {
    return "[MAX_NODES]";
  }

  state.nodes++;
  state.seen.add(objectValue);
  state.ancestors.add(objectValue);

  try {
    if (Array.isArray(value)) {
      const output: unknown[] = [];
      const itemCount = Math.min(value.length, MAX_SAFE_STRINGIFY_ARRAY_ITEMS);

      for (let index = 0; index < itemCount; index++) {
        output.push(normalizeForJson(value[index], state, depth + 1));
      }

      if (value.length > MAX_SAFE_STRINGIFY_ARRAY_ITEMS) {
        output.push(`[ARRAY_TRUNCATED:${value.length - MAX_SAFE_STRINGIFY_ARRAY_ITEMS}]`);
      }

      return output;
    }

    const output: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>);
    const entryCount = Math.min(entries.length, MAX_SAFE_STRINGIFY_OBJECT_KEYS);

    for (let index = 0; index < entryCount; index++) {
      const [key, childValue] = entries[index] ?? ["", undefined];
      output[key] = normalizeForJson(childValue, state, depth + 1);
    }

    if (entries.length > MAX_SAFE_STRINGIFY_OBJECT_KEYS) {
      output.__truncated_keys = entries.length - MAX_SAFE_STRINGIFY_OBJECT_KEYS;
    }

    return output;
  } finally {
    state.ancestors.delete(objectValue);
  }
}
