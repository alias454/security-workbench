import { describe, expect, it } from "vitest";
import { enforceInputSize, estimateInputBytes, megabytesToBytes } from "../src/inputLimits.js";

describe("input limits", () => {
  it("converts megabytes to bytes", () => {
    expect(megabytesToBytes(1)).toBe(1024 * 1024);
  });

  it("estimates string input size", () => {
    expect(estimateInputBytes("hello")).toBe(5);
  });

  it("estimates object graphs without JSON serialization amplification", () => {
    const shared = { value: "x".repeat(32) };
    const input = Array.from({ length: 1000 }, () => shared);

    expect(() => estimateInputBytes(input)).not.toThrow();
    expect(estimateInputBytes(input)).toBeLessThan(10_000);
  });

  it("estimates circular object graphs without throwing", () => {
    const input: Record<string, unknown> = { name: "root" };
    input.self = input;

    expect(() => estimateInputBytes(input)).not.toThrow();
  });

  it("refuses oversized input", () => {
    expect(() => enforceInputSize("hello", 0.000001)).toThrow(
      /Input refused:/
    );
  });

  it("accepts input under the limit", () => {
    expect(() => enforceInputSize("hello", 1)).not.toThrow();
  });
});
