# Plugin: plugin-network-registries

Deterministic local network registry artifact parsers, normalizers, lookup transforms, and evidence-backed reviewers.

Status:

```text
Package: plugins/plugin-network-registries
NPM name: @security-workbench/plugin-network-registries
Quality: first-party domain plugin
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 12
```

## Purpose

`plugin-network-registries` owns local ASN, IP prefix, and related registry artifact work.

The plugin is for user-supplied or control-owned registry data. It does not perform live enrichment.

Boundary:

```text
parse local artifacts only
no network
no filesystem access inside skills
no external binaries
no live RIR/RDAP/DNS/BGP lookups
no reputation claims
no malicious/benign ASN conclusions
```

## Implemented skills

| Skill | Input | Output summary |
|---|---|---|
| `parse_ip_prefix_list` | newline-oriented IP/prefix list | IPv4/IPv6 hosts and CIDR prefixes, comments, duplicates, malformed lines, prefix lengths |
| `parse_asn_list` | newline-oriented ASN list | AS-prefixed and bare ASNs, comments, optional notes, duplicates, malformed lines |
| `parse_asn_allow_deny_list` | ASN allow/deny policy list | allow/deny action, ASN, optional reasons, duplicate entries, conflicting actions |
| `parse_asn_observations` | ASN observation list | observed ASN rows with optional indicators, sources, timestamps, repeated ASN summaries |
| `parse_bgp_prefix_table` | BGP prefix/origin ASN table | IPv4/IPv6 CIDR prefixes, origin ASNs, duplicates, conflicting origins, prefix lengths |
| `parse_rir_delegated_stats` | pipe-delimited RIR/NRO delegated statistics snapshot | Version records, summary rows, ASN/IPv4/IPv6 resource records, registry/country/status/date counts, malformed lines |
| `parse_routeviews_prefix2as_snapshot` | RouteViews/CAIDA-style prefix-to-AS snapshot rows | IPv4/IPv6 prefixes, prefix lengths, origin ASN sets, duplicates, conflicting local origin observations, malformed lines |
| `normalize_network_registry_snapshot` | JSON object containing local prefix/ASN/BGP/policy/observation sources | Deduplicated local prefix and ASN records for local membership lookup |
| `lookup_ip_prefix_membership_local` | JSON object containing candidate IPs/prefixes and local network registry snapshot | Local most-specific prefix membership matches and unmatched candidates |
| `lookup_asn_membership_local` | JSON object containing candidate ASNs and local network registry snapshot | Local ASN membership matches, local policy observations, and unmatched candidates |
| `review_prefix_membership` | `lookup_ip_prefix_membership_local` output or JSON run result | Evidence-backed prefix membership review signals for unmatched candidates, multiple matches, origin conflicts, and origin ASN concentration |
| `review_asn_membership` | `lookup_asn_membership_local` output or JSON run result | Evidence-backed ASN membership review signals for unmatched ASNs, local allow/deny observations, policy conflicts, and local indicator observations |

## Planned candidates

```text
parse_rir_whois_text
```

## Current package shape

```text
plugins/plugin-network-registries/src/
  index.ts
  localOnlyPermissions.ts
  asnParsing.ts
  parseIpPrefixList.ts
  parseAsnList.ts
  parseAsnAllowDenyList.ts
  parseAsnObservations.ts
  parseBgpPrefixTable.ts
  parseRirDelegatedStats.ts
  parseRouteviewsPrefix2AsSnapshot.ts
  normalizeNetworkRegistrySnapshot.ts
  lookupIpPrefixMembershipLocal.ts
  lookupAsnMembershipLocal.ts
  reviewPrefixMembership.ts
  reviewAsnMembership.ts
plugins/plugin-network-registries/tests/
  parseIpPrefixList.test.ts
  parseAsnList.test.ts
  parseAsnAllowDenyList.test.ts
  parseAsnObservations.test.ts
  parseBgpPrefixTable.test.ts
  parseRirDelegatedStats.test.ts
  parseRouteviewsPrefix2AsSnapshot.test.ts
  normalizeNetworkRegistrySnapshot.test.ts
  lookupIpPrefixMembershipLocal.test.ts
  lookupAsnMembershipLocal.test.ts
  reviewPrefixMembership.test.ts
  reviewAsnMembership.test.ts
```

## Fixture examples

Run from repo root:

```bash
pnpm --filter @security-workbench/cli start skills run parse_ip_prefix_list --input-file "$PWD/fixtures/ip-prefixes/mixed-prefixes.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_asn_list --input-file "$PWD/fixtures/asn/asn-list.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_asn_allow_deny_list --input-file "$PWD/fixtures/asn/asn-allow-deny-list.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_asn_observations --input-file "$PWD/fixtures/asn/asn-observations.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_bgp_prefix_table --input-file "$PWD/fixtures/asn/bgp-prefix-table.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_rir_delegated_stats --input-file "$PWD/fixtures/asn/rir-delegated-stats.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run parse_routeviews_prefix2as_snapshot --input-file "$PWD/fixtures/asn/routeviews-prefix2as-snapshot.txt" --format pretty
pnpm --filter @security-workbench/cli start skills run normalize_network_registry_snapshot --input-file "$PWD/fixtures/asn/network-registry-snapshot.json" --format pretty
pnpm --filter @security-workbench/cli start skills run lookup_ip_prefix_membership_local --input-file "$PWD/fixtures/asn/network-registry-ip-lookup-input.json" --format pretty
pnpm --filter @security-workbench/cli start skills run lookup_ip_prefix_membership_local --input-file "$PWD/fixtures/asn/network-registry-ip-lookup-input.json" > /tmp/ip-prefix-membership.lookup.json
pnpm --filter @security-workbench/cli start skills run review_prefix_membership --input-file /tmp/ip-prefix-membership.lookup.json --format pretty
pnpm --filter @security-workbench/cli start skills run lookup_asn_membership_local --input-file "$PWD/fixtures/asn/network-registry-asn-lookup-input.json" --format pretty
pnpm --filter @security-workbench/cli start skills run lookup_asn_membership_local --input-file "$PWD/fixtures/asn/network-registry-asn-lookup-input.json" > /tmp/asn-membership.lookup.json
pnpm --filter @security-workbench/cli start skills run review_asn_membership --input-file /tmp/asn-membership.lookup.json --format pretty
```

## Role in workflows

```text
parse_ip_prefix_list      → prefix-membership workflows
parse_asn_list            → ASN/local-registry workflows
parse_asn_allow_deny_list → ASN policy review and local membership workflows
parse_asn_observations    → ASN concentration/reuse review workflows
parse_bgp_prefix_table    → prefix/origin ASN review workflows
parse_rir_delegated_stats → local allocation/assignment registry dataset workflows
parse_routeviews_prefix2as_snapshot → local routing-origin observation workflows
normalize_network_registry_snapshot → lookup_ip_prefix_membership_local / lookup_asn_membership_local
lookup_ip_prefix_membership_local → review_prefix_membership
lookup_asn_membership_local → review_asn_membership
```
