import { describe, expect, it } from "vitest";
import { parseRouteviewsPrefix2AsSnapshot, parseRouteviewsPrefix2AsSnapshotSkill } from "../src/parseRouteviewsPrefix2AsSnapshot.js";

const SAMPLE = [
  "# RouteViews prefix2as sample",
  "192.0.2.0\t24\t64500",
  "203.0.113.0 24 64500_64501 # multi-origin observation",
  "2001:db8:: 32 AS64502",
  "192.0.2.0 24 64500 # duplicate",
  "203.0.113.0 24 64502 # conflicting origin set",
].join("\n");

describe("parse_routeviews_prefix2as_snapshot", () => {
  it("is registered as a local-only parser skill", () => {
    expect(parseRouteviewsPrefix2AsSnapshotSkill.metadata.name).toBe("parse_routeviews_prefix2as_snapshot");
    expect(parseRouteviewsPrefix2AsSnapshotSkill.metadata.category).toBe("parser");
    expect(parseRouteviewsPrefix2AsSnapshotSkill.metadata.execution.network_access).toBe("none");
    expect(parseRouteviewsPrefix2AsSnapshotSkill.metadata.permissions?.network).toBe("none");
  });

  it("parses RouteViews-style prefix-to-AS snapshot rows", () => {
    const output = parseRouteviewsPrefix2AsSnapshot(SAMPLE);

    expect(output.artifact.type).toBe("routeviews_prefix2as_snapshot");
    expect(output.observed.comment_line_count).toBe(1);
    expect(output.observed.inline_comment_count).toBe(3);
    expect(output.observed.valid_entry_count).toBe(5);
    expect(output.observed.ipv4_prefix_count).toBe(4);
    expect(output.observed.ipv6_prefix_count).toBe(1);
    expect(output.observed.unique_prefix_count).toBe(3);
    expect(output.observed.unique_origin_asn_count).toBe(3);
    expect(output.observed.multi_origin_record_count).toBe(1);
    expect(output.observed.duplicate_entry_count).toBe(1);
    expect(output.observed.conflicting_prefix_count).toBe(1);
    expect(output.observed.prefix_lengths).toEqual({ "24": 4, "32": 1 });
    expect(output.observed.origin_asn_counts).toEqual({ AS64500: 3, AS64501: 1, AS64502: 2 });

    expect(output.observed.entries[1]).toMatchObject({
      line: 3,
      normalized_prefix: "203.0.113.0/24",
      origin_asns: ["AS64500", "AS64501"],
      origin_type: "set",
      comment: "multi-origin observation",
    });
    expect(output.observed.entries[2]).toMatchObject({
      normalized_prefix: "2001:db8::/32",
      ip_version: "ipv6",
      origin_asns: ["AS64502"],
    });
    expect(output.observed.duplicate_entries).toEqual([
      {
        normalized_prefix: "192.0.2.0/24",
        origin_asns: ["AS64500"],
        first_line: 2,
        duplicate_line: 5,
        occurrences: 2,
      },
    ]);
    expect(output.observed.conflicting_prefixes).toEqual([
      {
        normalized_prefix: "203.0.113.0/24",
        origin_sets: ["AS64500,AS64501", "AS64502"],
        lines: [3, 6],
      },
    ]);
    expect(output.limitations.join("\n")).toContain("does not query RouteViews");
  });

  it("supports brace-wrapped and comma-separated origin sets", () => {
    const output = parseRouteviewsPrefix2AsSnapshot("198.51.100.0 24 {64502,64501,64501}");

    expect(output.observed.entries).toHaveLength(1);
    expect(output.observed.entries[0]).toMatchObject({
      normalized_prefix: "198.51.100.0/24",
      origin_asns: ["AS64501", "AS64502"],
      origin_type: "set",
    });
  });

  it("preserves malformed lines while parsing valid rows", () => {
    const output = parseRouteviewsPrefix2AsSnapshot([
      "192.0.2.0 24 64500",
      "missing-fields",
      "203.0.113.0 nope 64501",
      "203.0.113.0 24 nope",
      "300.0.0.0 24 64502",
    ].join("\n"));

    expect(output.observed.valid_entry_count).toBe(1);
    expect(output.observed.malformed_line_count).toBe(4);
    expect(output.warnings).toHaveLength(4);
    expect(output.observed.invalid_lines.map((line) => line.reason)).toEqual([
      "row must contain prefix, prefix length, and origin ASN fields",
      "invalid prefix length",
      "invalid origin ASN token nope",
      "invalid prefix or prefix length",
    ]);
  });

  it("rejects inputs without any valid prefix-to-AS rows", () => {
    expect(() => parseRouteviewsPrefix2AsSnapshot("bad\n203.0.113.0 24 nope")).toThrow(
      "parse_routeviews_prefix2as_snapshot input did not contain any valid prefix-to-AS rows",
    );
  });
});
