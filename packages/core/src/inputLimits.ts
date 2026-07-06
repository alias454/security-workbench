import { Buffer } from "node:buffer";
import { PolicyRefusalError, ValidationError } from "./errors.js";

const BYTES_PER_MEGABYTE = 1024 * 1024;

export function megabytesToBytes(megabytes: number): number {
  if (!Number.isFinite(megabytes) || megabytes <= 0) {
    throw new ValidationError("max_artifact_size_mb must be a positive number");
  }

  return Math.floor(megabytes * BYTES_PER_MEGABYTE);
}

const MAX_INPUT_ESTIMATE_NODES = 100_000;

function primitiveEstimatedBytes(value: unknown): number {
  if (typeof value === "string") {
    return Buffer.byteLength(value, "utf8");
  }

  if (Buffer.isBuffer(value)) {
    return value.byteLength;
  }

  if (value === undefined || value === null) {
    return 0;
  }

  if (typeof value === "bigint") {
    return value.toString().length;
  }

  return String(value).length;
}

export function estimateInputBytes(input: unknown): number {
  if (input === null || typeof input !== "object" || Buffer.isBuffer(input)) {
    return primitiveEstimatedBytes(input);
  }

  const seen = new WeakSet<object>();
  const stack: unknown[] = [input];
  let estimatedBytes = 0;
  let nodes = 0;

  while (stack.length > 0) {
    const value = stack.pop();

    if (value === null || typeof value !== "object" || Buffer.isBuffer(value)) {
      estimatedBytes += primitiveEstimatedBytes(value);
      continue;
    }

    const objectValue = value as object;
    if (seen.has(objectValue)) {
      continue;
    }

    seen.add(objectValue);
    nodes += 1;

    if (nodes > MAX_INPUT_ESTIMATE_NODES) {
      throw new ValidationError("input cannot be safely measured: object graph is too large");
    }

    if (Array.isArray(value)) {
      estimatedBytes += 2;
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push(value[index]);
      }
      continue;
    }

    estimatedBytes += 2;
    for (const [key, nestedValue] of Object.entries(value as Record<string, unknown>)) {
      estimatedBytes += Buffer.byteLength(key, "utf8") + 3;
      stack.push(nestedValue);
    }
  }

  return estimatedBytes;
}

export function enforceInputSize(input: unknown, maxArtifactSizeMb: number): void {
  const maxBytes = megabytesToBytes(maxArtifactSizeMb);
  const actualBytes = estimateInputBytes(input);

  if (actualBytes > maxBytes) {
    throw new PolicyRefusalError(
      `Input refused: ${actualBytes} bytes exceeds max_artifact_size_mb=${maxArtifactSizeMb}`
    );
  }
}
