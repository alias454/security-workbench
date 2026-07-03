import { describe, expect, it } from "vitest";
import {
  lookupIpPrefixMembershipLocal,
  reviewPrefixMembership,
  reviewPrefixMembershipSkill,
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
  "203.0.113.10 # conflicting origin range",
  "203.0.113.20 # same origin cluster",
  "2001:db8:1::abcd # most specific ipv6",
  "198.51.100.20 # unmatched",
].join("\n");

describe("review_prefix_membership", () => {
  it("is registered as a local-only reviewer skill", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("review_prefix_membership");
    expect(reviewPrefixMembershipSkill.metadata).toMatchObject({
      name: "review_prefix_membership",
      category: "reviewer",
      execution: {
        mode: "local_only",
        network_access: "none",
        deterministic: true,
      },
    });
  });

  it("reviews local prefix lookup output for unmatched candidates, conflicts, and concentration", () => {
    const lookup = lookupIpPrefixMembershipLocal(JSON.stringify({
      candidates: candidateInput,
      registry: registryInput,
    }));
    const output = reviewPrefixMembership(lookup);

    expect(output.artifact.type).toBe("prefix_membership_review");
    expect(output.observed.reviewed_candidate_count).toBe(4);
    expect(output.observed.unmatched_candidate_count).toBe(1);
    expect(output.observed.multiple_match_candidate_count).toBe(1);
    expect(output.observed.origin_conflict_candidate_count).toBe(2);
    expect(output.observed.origin_asn_concentration_count).toBe(2);
    expect(output.observed.concentrated_origin_asns).toEqual(["AS64500", "AS64501"]);
    expect(output.signals.map((signal) => signal.type)).toEqual([
      "network.prefix.unmatched_candidate_observed",
      "network.prefix.multiple_matches_observed",
      "network.prefix.origin_conflict_match_observed",
      "network.prefix.origin_asn_concentration_observed",
    ]);
    expect(output.evidence).toHaveLength(4);
  });

  it("accepts JSON run results from lookup_ip_prefix_membership_local", () => {
    const lookup = lookupIpPrefixMembershipLocal(JSON.stringify({
      candidates: "198.51.100.20",
      registry: registryInput,
    }));
    const output = reviewPrefixMembership({
      skill: { name: "lookup_ip_prefix_membership_local", version: "0.1.0" },
      output: lookup,
    });

    expect(output.observed.reviewed_candidate_count).toBe(1);
    expect(output.observed.unmatched_candidate_count).toBe(1);
    expect(output.signals.map((signal) => signal.type)).toEqual(["network.prefix.unmatched_candidate_observed"]);
  });

  it("rejects malformed or unrelated input", () => {
    expect(() => reviewPrefixMembership("not json")).toThrow("review_prefix_membership input must be lookup_ip_prefix_membership_local output JSON or a JSON run result");
    expect(() => reviewPrefixMembership({ artifact: { type: "asn_membership_lookup" }, observed: {}, results: [] })).toThrow(
      "review_prefix_membership input must be lookup_ip_prefix_membership_local output with artifact.type ip_prefix_membership_lookup"
    );
    expect(() => reviewPrefixMembership({
      skill: { name: "lookup_asn_membership_local" },
      output: lookupIpPrefixMembershipLocal(JSON.stringify({ candidates: "203.0.113.10", registry: registryInput })),
    })).toThrow("review_prefix_membership JSON run result skill.name must be lookup_ip_prefix_membership_local");
  });
});
