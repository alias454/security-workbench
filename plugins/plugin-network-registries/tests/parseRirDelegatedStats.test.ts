import { describe, expect, it } from "vitest";
import { parseRirDelegatedStats, parseRirDelegatedStatsSkill } from "../src/parseRirDelegatedStats.js";
import { skills } from "../src/index.js";

async function runRirDelegatedStats(input: string) {
  return await parseRirDelegatedStatsSkill.run(input);
}

describe("parse_rir_delegated_stats", () => {
  it("exports the parser skill with local-only permissions", () => {
    expect(skills.map((skill) => skill.metadata.name)).toContain("parse_rir_delegated_stats");
    expect(parseRirDelegatedStatsSkill.metadata).toMatchObject({
      name: "parse_rir_delegated_stats",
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

  it("parses version, summary, ASN, IPv4, and IPv6 delegated records", async () => {
    const output = await runRirDelegatedStats([
      "# RIR delegated stats sample",
      "version|apnic|20260702|4|20260701|20260702|+0000",
      "apnic|*|asn|*|2|summary",
      "arin|US|asn|64500|2|20260701|allocated|opaque-id",
      "ripencc|DE|ipv4|192.0.2.0|256|20260701|assigned",
      "apnic|JP|ipv6|2001:db8::|32|20260701|allocated",
    ].join("\n"));

    expect(output.artifact).toEqual({ id: "artifact_rir_delegated_stats", type: "rir_delegated_stats" });
    expect(output.observed.line_ending).toBe("lf");
    expect(output.observed.physical_line_count).toBe(6);
    expect(output.observed.comment_line_count).toBe(1);
    expect(output.observed.valid_record_count).toBe(5);
    expect(output.observed.version_record_count).toBe(1);
    expect(output.observed.summary_record_count).toBe(1);
    expect(output.observed.resource_record_count).toBe(3);
    expect(output.observed.asn_record_count).toBe(1);
    expect(output.observed.ipv4_record_count).toBe(1);
    expect(output.observed.ipv6_record_count).toBe(1);
    expect(output.observed.extra_field_record_count).toBe(1);
    expect(output.observed.registry_counts).toEqual({ apnic: 1, arin: 1, ripencc: 1 });
    expect(output.observed.country_counts).toEqual({ DE: 1, JP: 1, US: 1 });
    expect(output.observed.resource_type_counts).toEqual({ asn: 1, ipv4: 1, ipv6: 1 });
    expect(output.observed.status_counts).toEqual({ allocated: 2, assigned: 1 });
    expect(output.observed.version_records).toEqual([
      {
        line: 2,
        kind: "version",
        registry: "apnic",
        serial: "20260702",
        record_count: 4,
        start_date: "20260701",
        end_date: "20260702",
        utc_offset: "+0000",
        extra_fields: [],
      },
    ]);
    expect(output.observed.summary_records).toEqual([
      {
        line: 3,
        kind: "summary",
        registry: "apnic",
        resource_type: "asn",
        count: 2,
        extra_fields: [],
      },
    ]);
    expect(output.observed.resource_records[0]).toMatchObject({
      line: 4,
      registry: "arin",
      country_code: "US",
      resource_type: "asn",
      asn_start: 64500,
      asn_count: 2,
      asn_end: 64501,
      normalized_start_asn: "AS64500",
      normalized_end_asn: "AS64501",
      extra_fields: ["opaque-id"],
    });
    expect(output.observed.resource_records[1]).toMatchObject({
      line: 5,
      resource_type: "ipv4",
      ipv4_start: "192.0.2.0",
      ipv4_count: 256,
      ipv4_end: "192.0.2.255",
    });
    expect(output.observed.resource_records[2]).toMatchObject({
      line: 6,
      resource_type: "ipv6",
      ipv6_start: "2001:db8::",
      ipv6_prefix_length: 32,
    });
    expect(output.warnings).toEqual([]);
  });

  it("preserves valid records and reports malformed delegated rows", async () => {
    const output = await runRirDelegatedStats([
      "arin|US|asn|64500|1|20260701|allocated",
      "arin|US|asn|not-asn|1|20260701|allocated",
      "arin|US|ipv4|999.0.0.1|256|20260701|assigned",
      "arin|US|ipv6|2001:db8::|129|20260701|allocated",
      "arin|*|asn|*|NaN|summary",
      "arin|US|ipv4|198.51.100.0|256|bad-date|assigned",
      "short|row",
    ].join("\n"));

    expect(output.observed.valid_record_count).toBe(1);
    expect(output.observed.resource_record_count).toBe(1);
    expect(output.observed.malformed_line_count).toBe(6);
    expect(output.observed.resource_records[0]).toMatchObject({
      resource_type: "asn",
      normalized_start_asn: "AS64500",
      normalized_end_asn: "AS64500",
    });
    expect(output.observed.invalid_lines).toEqual([
      { line: 2, value: "arin|US|asn|not-asn|1|20260701|allocated", reason: "ASN resource record has invalid ASN start" },
      { line: 3, value: "arin|US|ipv4|999.0.0.1|256|20260701|assigned", reason: "IPv4 resource record has invalid start address" },
      { line: 4, value: "arin|US|ipv6|2001:db8::|129|20260701|allocated", reason: "IPv6 resource record prefix length must be between 0 and 128" },
      { line: 5, value: "arin|*|asn|*|NaN|summary", reason: "summary record has invalid count" },
      { line: 6, value: "arin|US|ipv4|198.51.100.0|256|bad-date|assigned", reason: "resource record date must be a YYYYMMDD value" },
      { line: 7, value: "short|row", reason: "resource record must contain at least 7 fields" },
    ]);
    expect(output.warnings).toHaveLength(6);
  });

  it("warns about mixed line endings", async () => {
    const output = await runRirDelegatedStats("arin|US|asn|64500|1|20260701|allocated\r\napnic|JP|ipv6|2001:db8::|32|20260701|allocated\n");

    expect(output.observed.line_ending).toBe("mixed");
    expect(output.warnings).toContain("RIR delegated stats input contains mixed line endings.");
  });

  it("rejects empty input, inputs with no valid records, and non-string input", () => {
    expect(() => parseRirDelegatedStatsSkill.run("\n\t\n")).toThrow(
      "parse_rir_delegated_stats input must not be empty"
    );
    expect(() => parseRirDelegatedStats("# only comments\narin|US|asn|not-asn|1|20260701|allocated")).toThrow(
      "parse_rir_delegated_stats input did not contain any valid delegated stats records"
    );
    expect(() => parseRirDelegatedStatsSkill.run(123 as unknown as string)).toThrow(
      "parse_rir_delegated_stats input must be a string"
    );
  });
});
