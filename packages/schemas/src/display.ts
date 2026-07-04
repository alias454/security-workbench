export type DisplayModelVersion = 1;

export type DisplaySource = "runtime" | "plugin" | "artifact" | "derived";

export type DisplayTrust =
  | "trusted_runtime"
  | "plugin_generated"
  | "artifact_derived"
  | "untrusted_artifact_content";

export type DisplayTreatment = "plain" | "quoted" | "defanged" | "redacted" | "code" | "metadata";

export type DisplayPrimitive = string | number | boolean | null;

export interface DisplayText {
  readonly value: string;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
  readonly treatment?: DisplayTreatment;
}

export type DisplayValue = DisplayPrimitive | DisplayText;

export interface DisplayRow {
  readonly label: string;
  readonly value: DisplayValue;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
}

export interface DisplayTable {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly DisplayValue[])[];
  readonly maxRows?: number;
}

export interface DisplaySection {
  readonly title: string;
  readonly source?: DisplaySource;
  readonly trust?: DisplayTrust;
  readonly rows?: readonly DisplayRow[];
  readonly bullets?: readonly DisplayValue[];
  readonly table?: DisplayTable;
}

export interface DisplayModel {
  readonly version: DisplayModelVersion;
  readonly title?: string;
  readonly summary?: readonly DisplayRow[];
  readonly sections?: readonly DisplaySection[];
}
