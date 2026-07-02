import { describe, expect, it } from "vitest";
import {
  lookupAsnMembershipLocal,
  lookupAsnMembershipLocalSkill,
  normalizeNetworkRegistrySnapshot,
  parseAsnList,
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

describe("lookup_asn_membership_local", () => {
  it("is registered as a local-only transform skill", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("lookup_asn_membership_local");
    expect(lookupAsnMembershipLocalSkill.metadata).toMatchObject({
      name: "lookup_asn_membership_local",
      category: "transform",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
    });
  });

  it("matches candidate ASNs against local ASN registry records", () => {
    const output = lookupAsnMembershipLocal(JSON.stringify({
      asns: "AS64500\nAS64501\nAS64502\nAS64599",
      registry: registryInput,
    }));

    expect(output.artifact.type).toBe("asn_membership_lookup");
    expect(output.observed.candidate_entry_count).toBe(4);
    expect(output.observed.registry_asn_record_count).toBe(3);
    expect(output.observed.matched_asn_count).toBe(3);
    expect(output.observed.unmatched_asn_count).toBe(1);
    expect(output.observed.allow_observed_match_count).toBe(2);
    expect(output.observed.deny_observed_match_count).toBe(1);
    expect(output.observed.policy_conflict_match_count).toBe(1);
    expect(output.observed.matched_origin_prefix_count).toBe(2);
    expect(output.observed.unmatched_asns).toEqual(["AS64599"]);

    const allowed = output.results.find((result) => result.normalized_asn === "AS64500");
    expect(allowed).toMatchObject({
      matched: true,
      match: {
        policy_actions: ["allow"],
        policy_conflict: false,
        indicators: ["203.0.113.10"],
      },
    });

    const conflicted = output.results.find((result) => result.normalized_asn === "AS64502");
    expect(conflicted).toMatchObject({
      matched: true,
      match: {
        policy_actions: ["allow", "deny"],
        policy_conflict: true,
        origin_prefixes: ["2001:db8:1::/48"],
        indicators: ["198.51.100.20"],
      },
    });
  });

  it("accepts parsed candidates and normalized registry run results", () => {
    const candidates = parseAsnList("AS64500\nAS64599");
    const registry = normalizeNetworkRegistrySnapshot(JSON.stringify(registryInput));
    const output = lookupAsnMembershipLocal(JSON.stringify({
      candidates: { output: candidates },
      network_registry: { output: registry },
    }));

    expect(output.observed.candidate_source_type).toBe("asn_list");
    expect(output.observed.registry_source_type).toBe("normalized_network_registry_snapshot");
    expect(output.observed.matched_asn_count).toBe(1);
    expect(output.observed.unmatched_asn_count).toBe(1);
  });

  it("rejects malformed or missing input", () => {
    expect(() => lookupAsnMembershipLocalSkill.run("\n\t\n")).toThrow("lookup_asn_membership_local input must not be empty");
    expect(() => lookupAsnMembershipLocalSkill.run("not json")).toThrow("lookup_asn_membership_local input must be a JSON object");
    expect(() => lookupAsnMembershipLocalSkill.run(JSON.stringify({ registry: registryInput }))).toThrow(
      "lookup_asn_membership_local input must include candidate ASNs"
    );
    expect(() => lookupAsnMembershipLocalSkill.run(JSON.stringify({ asns: "AS64500" }))).toThrow(
      "lookup_asn_membership_local input must include a local network registry snapshot"
    );
  });
});
