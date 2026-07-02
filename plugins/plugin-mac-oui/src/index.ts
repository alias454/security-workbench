import { parseMacAddressListsSkill } from "./parseMacAddressLists.js";
import { parseOuiRegistrySnapshotsSkill } from "./parseOuiRegistrySnapshots.js";
import { normalizeOuiRegistrySnapshotSkill } from "./normalizeOuiRegistrySnapshot.js";
import { lookupMacVendorLocalSkill } from "./lookupMacVendorLocal.js";

export { parseMacAddressLists, parseMacAddressListsSkill } from "./parseMacAddressLists.js";
export { parseOuiRegistrySnapshots, parseOuiRegistrySnapshotsSkill } from "./parseOuiRegistrySnapshots.js";
export { normalizeOuiRegistrySnapshot, normalizeOuiRegistrySnapshotSkill } from "./normalizeOuiRegistrySnapshot.js";
export { lookupMacVendorLocal, lookupMacVendorLocalSkill } from "./lookupMacVendorLocal.js";

export type {
  MacAddressFormat,
  MacAddressListDuplicateEntry,
  MacAddressListEntry,
  MacAddressListInvalidLine,
  MacOuiLineEnding,
  ParseMacAddressListsOutput,
} from "./parseMacAddressLists.js";
export type {
  OuiRegistryConflictEntry,
  OuiRegistryDuplicateEntry,
  OuiRegistryInvalidLine,
  OuiRegistrySnapshotEntry,
  OuiRegistrySourceFormat,
  ParseOuiRegistrySnapshotsOutput,
} from "./parseOuiRegistrySnapshots.js";
export type {
  NormalizedOuiRegistryRecord,
  NormalizeOuiRegistrySnapshotOutput,
} from "./normalizeOuiRegistrySnapshot.js";
export type {
  LookupMacVendorLocalOutput,
  MacVendorLookupResult,
  MacVendorLookupStatus,
} from "./lookupMacVendorLocal.js";

export const skills = [
  parseMacAddressListsSkill,
  parseOuiRegistrySnapshotsSkill,
  normalizeOuiRegistrySnapshotSkill,
  lookupMacVendorLocalSkill,
] as const;
