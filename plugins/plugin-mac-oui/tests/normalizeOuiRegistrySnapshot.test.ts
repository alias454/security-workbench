import { describe, expect, it } from "vitest";
import { parseOuiRegistrySnapshots } from "../src/parseOuiRegistrySnapshots.js";
import {
  normalizeOuiRegistrySnapshot,
  normalizeOuiRegistrySnapshotSkill,
} from "../src/normalizeOuiRegistrySnapshot.js";
import { skills } from "../src/index.js";

async function runNormalizeOuiRegistrySnapshot(input: string) {
  return await normalizeOuiRegistrySnapshotSkill.run(input);
}

describe("normalize_oui_registry_snapshot", () => {
  it("exports the transform skill with local-only permissions", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("normalize_oui_registry_snapshot");
    expect(normalizeOuiRegistrySnapshotSkill.metadata).toMatchObject({
      name: "normalize_oui_registry_snapshot",
      category: "transform",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
      permissions: {
        network: "none",
        filesystem: "none",
        sends: [],
        persists: false,
        runs_external_binaries: false,
      },
      exposure: {
        hosted_default: "allowlist_only",
        requires_authentication: true,
        rate_limit_recommended: true,
        audit_required: true,
      },
    });
  });

  it("normalizes raw local OUI registry text into deduplicated records", async () => {
    const output = await runNormalizeOuiRegistrySnapshot([
      "00-11-22   (hex)        Example Devices Inc.",
      "001122     (base 16)    Example Devices Inc.",
      "AA-BB-CC Example Networks LLC",
      "AA:BB:CC Conflicting Example Networks LLC",
    ].join("\n"));

    expect(output.artifact).toEqual({
      id: "artifact_normalized_oui_registry_snapshot",
      type: "normalized_oui_registry_snapshot",
    });
    expect(output.observed.input_source_type).toBe("raw_text");
    expect(output.observed.parsed_entry_count).toBe(4);
    expect(output.observed.normalized_record_count).toBe(2);
    expect(output.observed.duplicate_assignment_count).toBe(2);
    expect(output.observed.conflicting_record_count).toBe(1);
    expect(output.records).toEqual([
      {
        normalized_oui: "00:11:22",
        assignment_id: "001122",
        organization: "Example Devices Inc.",
        organization_variants: ["Example Devices Inc."],
        source_lines: [1, 2],
        entry_count: 2,
        conflict: false,
      },
      {
        normalized_oui: "aa:bb:cc",
        assignment_id: "AABBCC",
        organization: "Example Networks LLC",
        organization_variants: ["Conflicting Example Networks LLC", "Example Networks LLC"],
        source_lines: [3, 4],
        entry_count: 2,
        conflict: true,
      },
    ]);
    expect(output.warnings).toContain(
      "OUI aa:bb:cc has conflicting organization variants in the normalized registry."
    );
  });

  it("accepts parse_oui_registry_snapshots output and JSON run results", async () => {
    const parsed = parseOuiRegistrySnapshots("00-11-22 Example Devices Inc.\nAA-BB-CC Example Networks LLC");
    const fromParsed = await runNormalizeOuiRegistrySnapshot(JSON.stringify(parsed));
    const fromRunResult = await runNormalizeOuiRegistrySnapshot(JSON.stringify({ output: parsed }));

    expect(fromParsed.observed.input_source_type).toBe("oui_registry_snapshot");
    expect(fromRunResult.observed.input_source_type).toBe("oui_registry_snapshot");
    expect(fromParsed.records).toEqual(fromRunResult.records);
  });

  it("rejects empty input, parsed inputs with no entries, and non-string input", () => {
    expect(() => normalizeOuiRegistrySnapshotSkill.run("\n\t\n")).toThrow(
      "normalize_oui_registry_snapshot input must not be empty"
    );
    expect(() => normalizeOuiRegistrySnapshot(JSON.stringify({ artifact: { type: "oui_registry_snapshot" }, observed: { entries: [] } }))).toThrow(
      "normalize_oui_registry_snapshot input did not contain any OUI registry entries"
    );
    expect(() => normalizeOuiRegistrySnapshotSkill.run(123 as unknown as string)).toThrow(
      "normalize_oui_registry_snapshot input must be a string"
    );
  });
});
