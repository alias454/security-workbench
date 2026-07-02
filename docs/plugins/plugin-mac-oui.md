# Plugin: plugin-mac-oui

First-party domain boundary for deterministic local MAC/OUI artifact work.

Status:

```text
Package: plugins/plugin-mac-oui
NPM name: @security-workbench/plugin-mac-oui
Quality: first-party domain plugin
Execution: local-only
Network: none
Persistence: none
External binaries: none
Implemented skills: 4
```

## Purpose

`plugin-mac-oui` owns local MAC address parsing, local OUI registry snapshot parsing and normalization, and local MAC vendor lookup work.

The plugin is intentionally separate from network registry work because MAC/OUI data has different artifact shapes, fixture needs, and review paths.

Boundary:

```text
parse local artifacts only
local lookup means user-supplied/control-owned OUI registry data
no network
no filesystem access inside skills
no external binaries
no live vendor lookup
no device ownership or asset identity conclusions
```

## Implemented skills

| Skill | Category | Purpose |
|---|---|---|
| `parse_mac_address_lists` | parser | Parses newline-oriented 48-bit MAC address lists into normalized local observations. |
| `parse_oui_registry_snapshots` | parser | Parses local 24-bit OUI registry snapshot rows into structured observations. |
| `normalize_oui_registry_snapshot` | transform | Deduplicates parsed or raw local OUI registry snapshots into normalized records for later lookup. |
| `lookup_mac_vendor_local` | transform | Matches MAC address observations to user-provided local OUI registry records. |

## Supported input posture

```text
parse_mac_address_lists:
  - colon format: 00:11:22:33:44:55
  - hyphen format: 00-11-22-33-44-55
  - dotted format: 0011.2233.4455
  - bare format: 001122334455
  - optional notes and # comments

parse_oui_registry_snapshots:
  - IEEE-style hex rows: 00-11-22 (hex) Example Devices Inc.
  - IEEE-style base 16 rows: 001122 (base 16) Example Devices Inc.
  - delimited local rows: 00:11:22, Example Devices Inc.
  - bare local rows: 001122 Example Devices Inc.

normalize_oui_registry_snapshot:
  - accepts raw OUI registry text
  - accepts parse_oui_registry_snapshots output
  - accepts JSON run results containing parse_oui_registry_snapshots output

lookup_mac_vendor_local:
  - accepts JSON object input with mac_addresses and oui_registry fields
  - mac_addresses may contain raw text, parse_mac_address_lists output, or JSON run results
  - oui_registry may contain raw text, parse_oui_registry_snapshots output, normalize_oui_registry_snapshot output, or JSON run results
```

## Limits

```text
24-bit OUI assignments only
no MA-M, MA-S, IAB, CID, or registry lifecycle modeling yet
local vendor lookup uses user-provided/control-owned OUI registry data only
no network enrichment
no asset identity conclusions
conflicting organization variants are preserved, not resolved
```

## Current package shape

```text
plugins/plugin-mac-oui/src/
  index.ts
  localOnlyPermissions.ts
  macParsing.ts
  parseMacAddressLists.ts
  parseOuiRegistrySnapshots.ts
  normalizeOuiRegistrySnapshot.ts
  lookupMacVendorLocal.ts
```
