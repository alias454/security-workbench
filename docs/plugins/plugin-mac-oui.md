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
Implemented skills: 0
```

## Purpose

`plugin-mac-oui` owns upcoming local MAC address, OUI registry snapshot normalization, and local MAC vendor lookup work.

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

```text
No registered skills yet.
```

## Planned candidates

```text
parse_mac_address_lists
parse_oui_registry_snapshots
normalize_oui_registry_snapshot
lookup_mac_vendor_local
```

## Current package shape

```text
plugins/plugin-mac-oui/src/
  index.ts
  localOnlyPermissions.ts
```
