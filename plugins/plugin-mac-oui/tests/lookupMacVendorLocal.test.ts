import { describe, expect, it } from "vitest";
import { parseMacAddressLists } from "../src/parseMacAddressLists.js";
import { normalizeOuiRegistrySnapshot } from "../src/normalizeOuiRegistrySnapshot.js";
import { lookupMacVendorLocal, lookupMacVendorLocalSkill } from "../src/lookupMacVendorLocal.js";
import { skills } from "../src/index.js";

async function runLookupMacVendorLocal(input: string) {
  return await lookupMacVendorLocalSkill.run(input);
}

describe("lookup_mac_vendor_local", () => {
  it("exports the transform skill with local-only permissions", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("lookup_mac_vendor_local");
    expect(lookupMacVendorLocalSkill.metadata).toMatchObject({
      name: "lookup_mac_vendor_local",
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

  it("matches raw MAC observations against raw local OUI registry text", async () => {
    const output = await runLookupMacVendorLocal(JSON.stringify({
      mac_addresses: [
        "00:11:22:33:44:55 laptop",
        "AA-BB-CC-DD-EE-FF access point",
        "66:77:88:99:aa:bb unknown lab device",
      ].join("\n"),
      oui_registry: [
        "00-11-22   (hex)        Example Devices Inc.",
        "AA:BB:CC, Example Networks LLC",
      ].join("\n"),
    }));

    expect(output.artifact).toEqual({ id: "artifact_mac_vendor_lookup", type: "mac_vendor_lookup" });
    expect(output.observed.mac_address_source_type).toBe("raw_text");
    expect(output.observed.oui_registry_source_type).toBe("raw_text");
    expect(output.observed.mac_entry_count).toBe(3);
    expect(output.observed.unique_mac_count).toBe(3);
    expect(output.observed.unique_oui_count).toBe(3);
    expect(output.observed.registry_record_count).toBe(2);
    expect(output.observed.matched_mac_count).toBe(2);
    expect(output.observed.unmatched_mac_count).toBe(1);
    expect(output.observed.matched_oui_count).toBe(2);
    expect(output.observed.unmatched_ouis).toEqual(["66:77:88"]);
    expect(output.observed.results).toMatchObject([
      {
        line: 1,
        normalized_mac: "00:11:22:33:44:55",
        normalized_oui: "00:11:22",
        status: "matched",
        organization: "Example Devices Inc.",
        organization_variants: ["Example Devices Inc."],
        registry_source_lines: [1],
        registry_entry_count: 1,
        registry_conflict: false,
      },
      {
        line: 2,
        normalized_mac: "aa:bb:cc:dd:ee:ff",
        normalized_oui: "aa:bb:cc",
        status: "matched",
        organization: "Example Networks LLC",
        registry_conflict: false,
      },
      {
        line: 3,
        normalized_mac: "66:77:88:99:aa:bb",
        normalized_oui: "66:77:88",
        status: "unmatched",
        organization: null,
        organization_variants: [],
      },
    ]);
    expect(output.warnings).toContain("No local OUI registry record matched 66:77:88.");
  });

  it("accepts parsed MAC output and normalized registry output, preserving conflicts", async () => {
    const macs = parseMacAddressLists([
      "00:11:22:33:44:55 laptop",
      "00-11-22-33-44-55 duplicate laptop",
      "AA-BB-CC-DD-EE-FF access point",
    ].join("\n"));
    const registry = normalizeOuiRegistrySnapshot([
      "00-11-22 Example Devices Inc.",
      "AA-BB-CC Example Networks LLC",
      "AA:BB:CC Conflicting Example Networks LLC",
    ].join("\n"));

    const output = await runLookupMacVendorLocal(JSON.stringify({
      mac_addresses: { output: macs },
      oui_registry: { output: registry },
    }));

    expect(output.observed.mac_address_source_type).toBe("mac_address_list");
    expect(output.observed.oui_registry_source_type).toBe("normalized_oui_registry_snapshot");
    expect(output.observed.mac_entry_count).toBe(3);
    expect(output.observed.unique_mac_count).toBe(2);
    expect(output.observed.duplicate_mac_count).toBe(1);
    expect(output.observed.matched_mac_count).toBe(3);
    expect(output.observed.unmatched_mac_count).toBe(0);
    expect(output.observed.conflicted_match_count).toBe(1);
    expect(output.observed.results[2]).toMatchObject({
      normalized_mac: "aa:bb:cc:dd:ee:ff",
      normalized_oui: "aa:bb:cc",
      status: "matched",
      organization: "Example Networks LLC",
      organization_variants: ["Conflicting Example Networks LLC", "Example Networks LLC"],
      registry_source_lines: [2, 3],
      registry_entry_count: 2,
      registry_conflict: true,
    });
    expect(output.warnings).toContain(
      "MAC aa:bb:cc:dd:ee:ff matched OUI aa:bb:cc with conflicting organization variants."
    );
  });

  it("accepts alternate field names", async () => {
    const output = await runLookupMacVendorLocal(JSON.stringify({
      macs: "00:11:22:33:44:55",
      registry: "00-11-22 Example Devices Inc.",
    }));

    expect(output.observed.matched_mac_count).toBe(1);
  });

  it("rejects malformed or incomplete input", () => {
    expect(() => lookupMacVendorLocalSkill.run("\n\t\n")).toThrow("lookup_mac_vendor_local input must not be empty");
    expect(() => lookupMacVendorLocal("not json")).toThrow(
      "lookup_mac_vendor_local input must be a JSON object with mac_addresses and oui_registry fields"
    );
    expect(() => lookupMacVendorLocal(JSON.stringify({ oui_registry: "00-11-22 Example Devices Inc." }))).toThrow(
      "lookup_mac_vendor_local input is missing mac_addresses"
    );
    expect(() => lookupMacVendorLocal(JSON.stringify({ mac_addresses: "00:11:22:33:44:55" }))).toThrow(
      "lookup_mac_vendor_local input is missing oui_registry"
    );
    expect(() => lookupMacVendorLocalSkill.run(123 as unknown as string)).toThrow(
      "lookup_mac_vendor_local input must be a string"
    );
  });
});
