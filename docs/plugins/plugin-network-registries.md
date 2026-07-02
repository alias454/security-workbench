# Plugin: plugin-network-registries

First-party domain boundary for deterministic local network registry artifact work.

Status:

```text
Package: plugins/plugin-network-registries
NPM name: @security-workbench/plugin-network-registries
Quality: first-party domain plugin
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 0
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

```text
No registered skills yet.
```

## Planned candidates

```text
parse_rir_whois_text
normalize_network_registry_snapshot
lookup_ip_prefix_membership_local
lookup_asn_membership_local
prefix_membership_review
asn_cluster_iocs
asn_denylist_review
```

## Current package shape

```text
plugins/plugin-network-registries/src/
  index.ts
  localOnlyPermissions.ts
```
