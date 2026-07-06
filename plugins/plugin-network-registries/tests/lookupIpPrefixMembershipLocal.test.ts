import { describe, expect, it } from "vitest";
import {
  lookupIpPrefixMembershipLocal,
  lookupIpPrefixMembershipLocalSkill,
  normalizeNetworkRegistrySnapshot,
  parseIpPrefixList,
  skills,
} from "../src/index.js";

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
    "AS64500 203.0.113.10 source=sensor-a",
    "asn=64502 198.51.100.20 source=sensor-b",
  ].join("\n"),
};

const candidateInput = [
  "192.0.2.55 # inside edge range",
  "198.51.100.10 # exact host",
  "203.0.113.10 # conflicting origin range",
  "2001:db8:1::abcd # most specific ipv6",
  "198.51.100.20 # unmatched",
].join("\n");

describe("lookup_ip_prefix_membership_local", () => {
  it("is registered as a local-only transform skill", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("lookup_ip_prefix_membership_local");
    expect(lookupIpPrefixMembershipLocalSkill.metadata).toMatchObject({
      name: "lookup_ip_prefix_membership_local",
      category: "transform",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
    });
  });

  it("matches candidate IP addresses against local prefix records", () => {
    const output = lookupIpPrefixMembershipLocal(JSON.stringify({
      candidates: candidateInput,
      registry: registryInput,
    }));

    expect(output.artifact.type).toBe("ip_prefix_membership_lookup");
    expect(output.observed.candidate_entry_count).toBe(5);
    expect(output.observed.registry_prefix_record_count).toBe(5);
    expect(output.observed.matched_candidate_count).toBe(4);
    expect(output.observed.unmatched_candidate_count).toBe(1);
    expect(output.observed.candidates_with_multiple_matches_count).toBe(1);
    expect(output.observed.candidates_with_origin_conflict_match_count).toBe(1);
    expect(output.observed.matched_origin_asns).toEqual(["AS64500", "AS64501", "AS64502"]);
    expect(output.observed.unmatched_values).toEqual(["198.51.100.20"]);

    const edgeResult = output.results.find((result) => result.normalized_value === "192.0.2.55");
    expect(edgeResult).toMatchObject({
      matched: true,
      match_count: 1,
      most_specific_match: {
        normalized_prefix: "192.0.2.0/24",
        origin_asns: [],
        origin_conflict: false,
      },
    });

    const conflictingResult = output.results.find((result) => result.normalized_value === "203.0.113.10");
    expect(conflictingResult).toMatchObject({
      matched: true,
      most_specific_match: {
        normalized_prefix: "203.0.113.0/24",
        origin_asns: ["AS64500", "AS64501"],
        origin_conflict: true,
      },
    });

    const ipv6Result = output.results.find((result) => result.normalized_value === "2001:db8:1::abcd");
    expect(ipv6Result?.matched).toBe(true);
    expect(ipv6Result?.match_count).toBe(2);
    expect(ipv6Result?.most_specific_match).toMatchObject({
      normalized_prefix: "2001:db8:1:0:0:0:0:0/48",
      origin_asns: ["AS64502"],
    });
  });

  it("does not share match object references between most-specific and full match lists", () => {
    const output = lookupIpPrefixMembershipLocal(JSON.stringify({
      candidates: "203.0.113.10",
      registry: registryInput,
    }));

    const result = output.results[0];
    expect(result?.most_specific_match).toEqual(result?.matches[0]);
    expect(result?.most_specific_match).not.toBe(result?.matches[0]);
  });

  it("accepts parsed candidates and normalized registry run results", () => {
    const candidates = parseIpPrefixList("203.0.113.10\n198.51.100.20");
    const registry = normalizeNetworkRegistrySnapshot(JSON.stringify(registryInput));
    const output = lookupIpPrefixMembershipLocal(JSON.stringify({
      candidates: { output: candidates },
      network_registry: { output: registry },
    }));

    expect(output.observed.candidate_source_type).toBe("ip_prefix_list");
    expect(output.observed.registry_source_type).toBe("normalized_network_registry_snapshot");
    expect(output.observed.matched_candidate_count).toBe(1);
    expect(output.observed.unmatched_candidate_count).toBe(1);
  });

  it("matches candidate CIDR prefixes when they are contained by local registry prefixes", () => {
    const output = lookupIpPrefixMembershipLocal(JSON.stringify({
      ip_prefixes: "192.0.2.128/25\n203.0.114.0/24",
      network_registry_snapshot: registryInput,
    }));

    expect(output.observed.candidate_cidr_prefix_count).toBe(2);
    expect(output.results[0]).toMatchObject({
      normalized_value: "192.0.2.128/25",
      matched: true,
      most_specific_match: {
        normalized_prefix: "192.0.2.0/24",
      },
    });
    expect(output.results[1]).toMatchObject({
      normalized_value: "203.0.114.0/24",
      matched: false,
    });
  });

  it("rejects malformed or missing input", () => {
    expect(() => lookupIpPrefixMembershipLocalSkill.run("\n\t\n")).toThrow("lookup_ip_prefix_membership_local input must not be empty");
    expect(() => lookupIpPrefixMembershipLocalSkill.run("not json")).toThrow("lookup_ip_prefix_membership_local input must be a JSON object");
    expect(() => lookupIpPrefixMembershipLocalSkill.run(JSON.stringify({ registry: registryInput }))).toThrow(
      "lookup_ip_prefix_membership_local input must include candidate IP addresses or prefixes"
    );
    expect(() => lookupIpPrefixMembershipLocalSkill.run(JSON.stringify({ candidates: "192.0.2.1" }))).toThrow(
      "lookup_ip_prefix_membership_local input must include a local network registry snapshot"
    );
  });
});
