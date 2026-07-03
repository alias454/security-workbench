import { describe, expect, it } from "vitest";
import {
  lookupAsnMembershipLocal,
  reviewAsnMembership,
  reviewAsnMembershipSkill,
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

describe("review_asn_membership", () => {
  it("is registered as a local-only reviewer skill", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("review_asn_membership");
    expect(reviewAsnMembershipSkill.metadata).toMatchObject({
      name: "review_asn_membership",
      category: "reviewer",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
    });
  });

  it("reviews local ASN lookup output for unmatched ASNs, policy observations, and conflicts", () => {
    const lookup = lookupAsnMembershipLocal(JSON.stringify({
      asns: "AS64500\nAS64501\nAS64502\nAS64599",
      registry: registryInput,
    }));
    const output = reviewAsnMembership(lookup);

    expect(output.artifact.type).toBe("asn_membership_review");
    expect(output.observed.reviewed_asn_count).toBe(4);
    expect(output.observed.matched_asn_count).toBe(3);
    expect(output.observed.unmatched_asn_count).toBe(1);
    expect(output.observed.allow_policy_match_count).toBe(2);
    expect(output.observed.deny_policy_match_count).toBe(1);
    expect(output.observed.policy_conflict_match_count).toBe(1);
    expect(output.observed.asn_with_indicator_observation_count).toBe(2);
    expect(output.observed.asn_with_origin_prefix_count).toBe(3);
    expect(output.signals.map((signal) => signal.type)).toEqual([
      "network.asn.unmatched_candidate_observed",
      "network.asn.allow_policy_match_observed",
      "network.asn.deny_policy_match_observed",
      "network.asn.policy_conflict_observed",
      "network.asn.indicator_observations_observed",
    ]);
    expect(output.evidence).toHaveLength(5);
  });

  it("accepts JSON run results from lookup_asn_membership_local", () => {
    const lookup = lookupAsnMembershipLocal(JSON.stringify({
      asns: "AS64599",
      registry: registryInput,
    }));
    const output = reviewAsnMembership({
      skill: { name: "lookup_asn_membership_local", version: "0.1.0" },
      output: lookup,
    });

    expect(output.observed.reviewed_asn_count).toBe(1);
    expect(output.observed.unmatched_asn_count).toBe(1);
    expect(output.signals.map((signal) => signal.type)).toEqual(["network.asn.unmatched_candidate_observed"]);
  });

  it("rejects malformed or unrelated input", () => {
    expect(() => reviewAsnMembership("not json")).toThrow("review_asn_membership input must be lookup_asn_membership_local output JSON or a JSON run result");
    expect(() => reviewAsnMembership({ artifact: { type: "ip_prefix_membership_lookup" }, observed: {}, results: [] })).toThrow(
      "review_asn_membership input must be lookup_asn_membership_local output with artifact.type asn_membership_lookup"
    );
    expect(() => reviewAsnMembership({
      skill: { name: "lookup_ip_prefix_membership_local" },
      output: lookupAsnMembershipLocal(JSON.stringify({ asns: "AS64500", registry: registryInput })),
    })).toThrow("review_asn_membership JSON run result skill.name must be lookup_asn_membership_local");
  });
});
