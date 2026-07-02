import { describe, expect, it } from "vitest";
import { parseOuiRegistrySnapshots, parseOuiRegistrySnapshotsSkill } from "../src/parseOuiRegistrySnapshots.js";
import { skills } from "../src/index.js";

async function runOuiRegistrySnapshots(input: string) {
  return await parseOuiRegistrySnapshotsSkill.run(input);
}

describe("parse_oui_registry_snapshots", () => {
  it("exports the parser skill with local-only permissions", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("parse_oui_registry_snapshots");
    expect(parseOuiRegistrySnapshotsSkill.metadata).toMatchObject({
      name: "parse_oui_registry_snapshots",
      category: "parser",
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

  it("parses common local OUI registry row formats, comments, duplicates, and conflicts", async () => {
    const output = await runOuiRegistrySnapshots([
      "# local OUI registry snapshot",
      "00-11-22   (hex)        Example Devices Inc.",
      "001122     (base 16)    Example Devices Inc.",
      "AA:BB:CC, Example Networks LLC",
      "AA-BB-CC Conflicting Example Networks LLC # local override",
      "DDEEFF Another Vendor Ltd",
    ].join("\n"));

    expect(output.artifact).toEqual({ id: "artifact_oui_registry_snapshot", type: "oui_registry_snapshot" });
    expect(output.observed.line_ending).toBe("lf");
    expect(output.observed.physical_line_count).toBe(6);
    expect(output.observed.comment_line_count).toBe(1);
    expect(output.observed.inline_comment_count).toBe(1);
    expect(output.observed.valid_entry_count).toBe(5);
    expect(output.observed.unique_oui_count).toBe(3);
    expect(output.observed.organization_count).toBe(4);
    expect(output.observed.source_format_counts).toEqual({ ieee_hex: 1, ieee_base16: 1, delimited: 2, bare: 1 });
    expect(output.observed.entries[0]).toMatchObject({
      line: 2,
      assignment_id: "001122",
      normalized_oui: "00:11:22",
      organization: "Example Devices Inc.",
      source_format: "ieee_hex",
    });
    expect(output.observed.duplicate_assignment_count).toBe(1);
    expect(output.observed.duplicate_entries).toEqual([
      {
        normalized_oui: "00:11:22",
        organization: "Example Devices Inc.",
        first_line: 2,
        duplicate_line: 3,
        occurrences: 2,
      },
    ]);
    expect(output.observed.conflicting_assignment_count).toBe(1);
    expect(output.observed.conflicting_entries).toEqual([
      {
        normalized_oui: "aa:bb:cc",
        organizations: ["Conflicting Example Networks LLC", "Example Networks LLC"],
        lines: [4, 5],
      },
    ]);
    expect(output.warnings).toContain("OUI aa:bb:cc has conflicting organization names on lines 4, 5.");
  });

  it("preserves valid entries and reports malformed lines", async () => {
    const output = await runOuiRegistrySnapshots([
      "00-11-22 Example Devices Inc.",
      "00-11 Example Missing Octet",
      "GGHHII Bad Hex Corp",
      "001122",
    ].join("\n"));

    expect(output.observed.valid_entry_count).toBe(1);
    expect(output.observed.malformed_line_count).toBe(3);
    expect(output.observed.entries[0]).toMatchObject({
      normalized_oui: "00:11:22",
      organization: "Example Devices Inc.",
    });
    expect(output.observed.invalid_lines).toEqual([
      { line: 2, value: "00-11 Example Missing Octet", reason: "line must contain a supported OUI assignment and organization name" },
      { line: 3, value: "GGHHII Bad Hex Corp", reason: "line must contain a supported OUI assignment and organization name" },
      { line: 4, value: "001122", reason: "line must contain a supported OUI assignment and organization name" },
    ]);
    expect(output.warnings).toHaveLength(3);
  });

  it("warns about mixed line endings", async () => {
    const output = await runOuiRegistrySnapshots("00-11-22 Example Devices Inc.\r\nAA-BB-CC Example Networks LLC\n");

    expect(output.observed.line_ending).toBe("mixed");
    expect(output.warnings).toContain("OUI registry snapshot input contains mixed line endings.");
  });

  it("rejects empty input, inputs with no valid entries, and non-string input", () => {
    expect(() => parseOuiRegistrySnapshotsSkill.run("\n\t\n")).toThrow(
      "parse_oui_registry_snapshots input must not be empty"
    );
    expect(() => parseOuiRegistrySnapshots("# only comments\n001122")).toThrow(
      "parse_oui_registry_snapshots input did not contain any valid OUI registry entries"
    );
    expect(() => parseOuiRegistrySnapshotsSkill.run(123 as unknown as string)).toThrow(
      "parse_oui_registry_snapshots input must be a string"
    );
  });
});
