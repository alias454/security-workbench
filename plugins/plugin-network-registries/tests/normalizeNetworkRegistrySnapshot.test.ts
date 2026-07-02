import { describe, expect, it } from "vitest";
import { normalizeNetworkRegistrySnapshot, normalizeNetworkRegistrySnapshotSkill, skills } from "../src/index.js";
import { parseAsnAllowDenyList } from "../src/parseAsnAllowDenyList.js";
import { parseIpPrefixList } from "../src/parseIpPrefixList.js";

const registryInput = {
  ip_prefixes: [
    "192.0.2.0/24 # edge range",
    "192.0.2.0/24 # duplicate edge range",
    "2001:db8::/32",
    "198.51.100.10",
  ].join("\n"),
  bgp_prefixes: [
    "203.0.113.0/24 AS64500 edge origin",
    "203.0.113.0/24 AS64501 conflicting origin",
    "2001:db8:1::/48 AS64502 ipv6 origin",
  ].join("\n"),
  asns: ["AS64500 edge", "64501 partner", "AS64500 duplicate"].join("\n"),
  asn_policy: ["allow AS64500 trusted", "deny AS64502 blocked", "allow AS64502 conflict"].join("\n"),
  asn_observations: [
    "AS64500 indicator=203.0.113.10 source=sensor-a",
    "asn=64502 198.51.100.20 source=sensor-b",
  ].join("\n"),
};

describe("normalize_network_registry_snapshot", () => {
  it("is registered as a local-only transform skill", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("normalize_network_registry_snapshot");
    expect(normalizeNetworkRegistrySnapshotSkill.metadata).toMatchObject({
      name: "normalize_network_registry_snapshot",
      category: "transform",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
    });
  });

  it("normalizes local prefix, BGP, ASN, policy, and observation sources", () => {
    const output = normalizeNetworkRegistrySnapshot(JSON.stringify(registryInput));

    expect(output.artifact.type).toBe("normalized_network_registry_snapshot");
    expect(output.observed.input_source_types).toEqual({
      ip_prefixes: "raw_text",
      bgp_prefixes: "raw_text",
      asns: "raw_text",
      asn_policy: "raw_text",
      asn_observations: "raw_text",
    });
    expect(output.observed.parsed_ip_prefix_entry_count).toBe(4);
    expect(output.observed.parsed_bgp_prefix_entry_count).toBe(3);
    expect(output.observed.parsed_asn_entry_count).toBe(3);
    expect(output.observed.parsed_asn_policy_entry_count).toBe(3);
    expect(output.observed.parsed_asn_observation_count).toBe(2);
    expect(output.observed.normalized_prefix_record_count).toBe(5);
    expect(output.observed.normalized_asn_record_count).toBe(3);
    expect(output.observed.ipv4_prefix_record_count).toBe(3);
    expect(output.observed.ipv6_prefix_record_count).toBe(2);
    expect(output.observed.duplicate_prefix_record_count).toBe(2);
    expect(output.observed.prefix_origin_conflict_count).toBe(1);
    expect(output.observed.asn_policy_conflict_count).toBe(1);
    expect(output.observed.allow_asn_record_count).toBe(2);
    expect(output.observed.deny_asn_record_count).toBe(1);

    const hostRecord = output.prefix_records.find((record) => record.normalized_prefix === "198.51.100.10/32");
    expect(hostRecord).toMatchObject({
      ip_version: "ipv4",
      prefix_length: 32,
      source_types: ["ip_prefix_list"],
      origin_asns: [],
      origin_conflict: false,
    });

    const conflictingPrefix = output.prefix_records.find((record) => record.normalized_prefix === "203.0.113.0/24");
    expect(conflictingPrefix).toMatchObject({
      origin_asns: ["AS64500", "AS64501"],
      origin_asn_numbers: [64500, 64501],
      origin_conflict: true,
      entry_count: 2,
      duplicate_count: 1,
    });

    const conflictedAsn = output.asn_records.find((record) => record.normalized_asn === "AS64502");
    expect(conflictedAsn).toMatchObject({
      asn_number: 64502,
      policy_actions: ["allow", "deny"],
      policy_conflict: true,
      origin_prefixes: ["2001:db8:1::/48"],
      indicators: ["198.51.100.20"],
      observation_count: 1,
    });
    expect(output.warnings).toContain("Prefix 203.0.113.0/24 has multiple observed origin ASNs in the local registry snapshot.");
    expect(output.warnings).toContain("ASN AS64502 has both allow and deny policy observations in the local registry snapshot.");
  });

  it("accepts parsed outputs and JSON run result wrappers", () => {
    const parsedPrefixes = parseIpPrefixList("192.0.2.0/24\n198.51.100.10");
    const parsedPolicy = parseAsnAllowDenyList("deny AS64500 blocked");
    const output = normalizeNetworkRegistrySnapshot(JSON.stringify({
      ip_prefixes: parsedPrefixes,
      asn_policy: { output: parsedPolicy },
    }));

    expect(output.observed.input_source_types).toEqual({
      ip_prefixes: "ip_prefix_list",
      asn_policy: "asn_allow_deny_list",
    });
    expect(output.observed.normalized_prefix_record_count).toBe(2);
    expect(output.observed.normalized_asn_record_count).toBe(1);
    expect(output.asn_records[0]).toMatchObject({
      normalized_asn: "AS64500",
      policy_actions: ["deny"],
      policy_conflict: false,
    });
  });

  it("accepts a single parsed parser output as top-level input", () => {
    const parsedPrefixes = parseIpPrefixList("192.0.2.0/24");
    const output = normalizeNetworkRegistrySnapshot(JSON.stringify({ output: parsedPrefixes }));

    expect(output.observed.input_source_types).toEqual({ ip_prefixes: "ip_prefix_list" });
    expect(output.prefix_records).toHaveLength(1);
    expect(output.prefix_records[0]?.normalized_prefix).toBe("192.0.2.0/24");
  });

  it("rejects malformed or missing input", () => {
    expect(() => normalizeNetworkRegistrySnapshotSkill.run("\n\t\n")).toThrow("normalize_network_registry_snapshot input must not be empty");
    expect(() => normalizeNetworkRegistrySnapshotSkill.run("not json")).toThrow("normalize_network_registry_snapshot input must be a JSON object");
    expect(() => normalizeNetworkRegistrySnapshotSkill.run("{}")).toThrow(
      "normalize_network_registry_snapshot input must include at least one supported network registry field"
    );
    expect(() => normalizeNetworkRegistrySnapshotSkill.run(JSON.stringify({ ip_prefixes: 42 }))).toThrow(
      "normalize_network_registry_snapshot ip_prefixes field must be a string or object"
    );
  });
});
