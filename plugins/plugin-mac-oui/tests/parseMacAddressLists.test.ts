import { describe, expect, it } from "vitest";
import { parseMacAddressLists, parseMacAddressListsSkill } from "../src/parseMacAddressLists.js";
import { skills } from "../src/index.js";

async function runMacAddressLists(input: string) {
  return await parseMacAddressListsSkill.run(input);
}

describe("parse_mac_address_lists", () => {
  it("exports the parser skill with local-only permissions", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("parse_mac_address_lists");
    expect(parseMacAddressListsSkill.metadata).toMatchObject({
      name: "parse_mac_address_lists",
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

  it("parses common 48-bit MAC address formats, notes, comments, and duplicates", async () => {
    const output = await runMacAddressLists([
      "# device list",
      "00:11:22:33:44:55 laptop",
      "AA-BB-CC-DD-EE-FF # uppercase hyphen",
      "aabb.ccdd.eeff switch",
      "001122334455, duplicate bare",
    ].join("\n"));

    expect(output.artifact).toEqual({ id: "artifact_mac_address_list", type: "mac_address_list" });
    expect(output.observed.line_ending).toBe("lf");
    expect(output.observed.physical_line_count).toBe(5);
    expect(output.observed.comment_line_count).toBe(1);
    expect(output.observed.inline_comment_count).toBe(1);
    expect(output.observed.valid_entry_count).toBe(4);
    expect(output.observed.unique_mac_count).toBe(2);
    expect(output.observed.unique_oui_count).toBe(2);
    expect(output.observed.normalized_macs).toEqual([
      "00:11:22:33:44:55",
      "aa:bb:cc:dd:ee:ff",
      "aa:bb:cc:dd:ee:ff",
      "00:11:22:33:44:55",
    ]);
    expect(output.observed.address_format_counts).toEqual({ colon: 1, hyphen: 1, dot: 1, bare: 1 });
    expect(output.observed.oui_counts).toEqual({ "00:11:22": 2, "aa:bb:cc": 2 });
    expect(output.observed.entries[0]).toMatchObject({
      line: 2,
      value: "00:11:22:33:44:55 laptop",
      normalized_mac: "00:11:22:33:44:55",
      normalized_oui: "00:11:22",
      format: "colon",
      note: "laptop",
      comment: null,
    });
    expect(output.observed.duplicate_entry_count).toBe(2);
    expect(output.observed.duplicate_entries).toEqual([
      {
        normalized_mac: "00:11:22:33:44:55",
        first_line: 2,
        duplicate_line: 5,
        occurrences: 2,
      },
      {
        normalized_mac: "aa:bb:cc:dd:ee:ff",
        first_line: 3,
        duplicate_line: 4,
        occurrences: 2,
      },
    ]);
    expect(output.warnings).toEqual([]);
  });

  it("preserves valid entries and reports malformed lines", async () => {
    const output = await runMacAddressLists([
      "00:11:22:33:44:55",
      "00:11:22:33:44",
      "gg:11:22:33:44:55",
      "00:11:22:33:44:55 extra token with spaces",
      "not-a-mac",
    ].join("\n"));

    expect(output.observed.valid_entry_count).toBe(2);
    expect(output.observed.malformed_line_count).toBe(3);
    expect(output.observed.entries.map((entry) => entry.normalized_mac)).toEqual([
      "00:11:22:33:44:55",
      "00:11:22:33:44:55",
    ]);
    expect(output.observed.entries[1].note).toBe("extra token with spaces");
    expect(output.observed.invalid_lines).toEqual([
      { line: 2, value: "00:11:22:33:44", reason: "line must start with one supported 48-bit MAC address token" },
      { line: 3, value: "gg:11:22:33:44:55", reason: "line must start with one supported 48-bit MAC address token" },
      { line: 5, value: "not-a-mac", reason: "line must start with one supported 48-bit MAC address token" },
    ]);
    expect(output.warnings).toHaveLength(3);
  });

  it("warns about mixed line endings", async () => {
    const output = await runMacAddressLists("00:11:22:33:44:55\r\naa-bb-cc-dd-ee-ff\n");

    expect(output.observed.line_ending).toBe("mixed");
    expect(output.warnings).toContain("MAC address list input contains mixed line endings.");
  });

  it("rejects empty input, inputs with no valid entries, and non-string input", () => {
    expect(() => parseMacAddressListsSkill.run("\n\t\n")).toThrow("parse_mac_address_lists input must not be empty");
    expect(() => parseMacAddressLists("# only comments\nnot-a-mac")).toThrow(
      "parse_mac_address_lists input did not contain any valid MAC address entries"
    );
    expect(() => parseMacAddressListsSkill.run(123 as unknown as string)).toThrow(
      "parse_mac_address_lists input must be a string"
    );
  });
});
