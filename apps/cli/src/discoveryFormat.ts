import type {
  DiscoveryMetadata,
  SkillCategory,
  SkillMetadata,
  WorkflowDefinition,
  WorkflowDiscoveryMetadata,
} from "@security-workbench/schemas";
import { safeDisplayString } from "./displayFormat.js";

export interface DiscoveryRenderLimits {
  readonly summaryChars?: number;
  readonly aboutChars?: number;
  readonly itemChars?: number;
  readonly maxUseCases?: number;
  readonly maxLimits?: number;
  readonly maxInputs?: number;
}

export interface ResolvedSkillDiscovery {
  readonly summary: string;
  readonly about: string;
  readonly use_cases: readonly string[];
  readonly limits: readonly string[];
}

export interface ResolvedWorkflowDiscovery extends ResolvedSkillDiscovery {
  readonly inputs: readonly string[];
  readonly output?: string;
}

const DEFAULT_LIMITS = {
  summaryChars: 96,
  aboutChars: 800,
  itemChars: 160,
  maxUseCases: 6,
  maxLimits: 8,
  maxInputs: 6,
} as const;

const ACRONYMS = new Map<string, string>([
  ["asn", "ASN"],
  ["bgp", "BGP"],
  ["caida", "CAIDA"],
  ["cidr", "CIDR"],
  ["csv", "CSV"],
  ["cve", "CVE"],
  ["cves", "CVEs"],
  ["dns", "DNS"],
  ["github", "GitHub"],
  ["grype", "Grype"],
  ["html", "HTML"],
  ["http", "HTTP"],
  ["https", "HTTPS"],
  ["ioc", "IOC"],
  ["iocs", "IOCs"],
  ["ip", "IP"],
  ["ipv4", "IPv4"],
  ["ipv6", "IPv6"],
  ["json", "JSON"],
  ["jwt", "JWT"],
  ["mac", "MAC"],
  ["md5", "MD5"],
  ["ndjson", "NDJSON"],
  ["nfc", "NFC"],
  ["nro", "NRO"],
  ["oui", "OUI"],
  ["pem", "PEM"],
  ["rir", "RIR"],
  ["routeviews", "RouteViews"],
  ["sarif", "SARIF"],
  ["sbom", "SBOM"],
  ["semgrep", "Semgrep"],
  ["sha1", "SHA-1"],
  ["sha256", "SHA-256"],
  ["sha512", "SHA-512"],
  ["spdx", "SPDX"],
  ["url", "URL"],
  ["urls", "URLs"],
  ["utf", "UTF"],
  ["uuid", "UUID"],
  ["uuids", "UUIDs"],
  ["yaml", "YAML"],
  ["x509", "X.509"],
]);

const SUBJECT_OVERRIDES = new Map<string, string>([
  ["base64_decode", "Base64 text"],
  ["base64_encode", "Base64 text"],
  ["base32_decode", "Base32 text"],
  ["base32_encode", "Base32 text"],
  ["hex_decode", "hex text"],
  ["hex_encode", "hex text"],
  ["md5_hash", "MD5 hash"],
  ["sha1_hash", "SHA-1 hash"],
  ["sha256_hash", "SHA-256 hash"],
  ["sha512_hash", "SHA-512 hash"],
  ["json_parse", "JSON text"],
  ["json_format", "JSON text"],
  ["parse_jwt", "JWT header and claims"],
  ["review_jwt", "JWT header and claim signals"],
  ["parse_pem_certificate", "PEM certificate metadata"],
  ["review_certificate", "certificate metadata signals"],
  ["parse_browser_extension_manifest", "browser extension manifests"],
  ["review_browser_extension_permissions", "browser extension permission signals"],
  ["score_browser_extension_risk", "browser extension review attention"],
  ["generate_browser_extension_finding", "browser extension finding output"],
  ["parse_sarif", "SARIF results"],
  ["parse_semgrep_json", "Semgrep JSON results"],
  ["parse_checkov_json", "Checkov JSON results"],
  ["parse_grype_json", "Grype JSON results"],
  ["review_static_analysis_results", "static-analysis signals"],
  ["score_static_analysis_attention", "static-analysis review attention"],
  ["generate_static_analysis_triage_summary", "static-analysis triage output"],
  ["parse_sbom", "SBOM inventory metadata"],
  ["review_sbom", "SBOM inventory-quality signals"],
  ["parse_package_json", "package.json metadata"],
  ["parse_lockfiles", "package lockfile metadata"],
  ["review_package", "package inventory and install-surface signals"],
  ["parse_email_headers", "email headers"],
  ["review_email_header", "email header signals"],
  ["parse_http_headers", "HTTP headers"],
  ["review_security_headers", "HTTP security-header signals"],
  ["review_url", "URL structure signals"],
  ["parse_url", "URL components"],
  ["extract_defanged_urls", "defanged URLs"],
  ["normalize_indicators", "candidate indicators"],
  ["normalize_network_registry_snapshot", "local network registry records"],
  ["lookup_ip_prefix_membership_local", "IP prefix membership locally"],
  ["lookup_asn_membership_local", "ASN membership locally"],
  ["review_prefix_membership", "local prefix membership signals"],
  ["review_asn_membership", "local ASN membership signals"],
  ["lookup_mac_vendor_local", "MAC vendor records locally"],
  ["normalize_oui_registry_snapshot", "OUI registry records"],
  ["generate_finding", "generic finding output"],
  ["export_markdown", "Markdown output"],
  ["export_json", "JSON output"],
]);

function limits(options: DiscoveryRenderLimits): Required<DiscoveryRenderLimits> {
  return {
    summaryChars: options.summaryChars ?? DEFAULT_LIMITS.summaryChars,
    aboutChars: options.aboutChars ?? DEFAULT_LIMITS.aboutChars,
    itemChars: options.itemChars ?? DEFAULT_LIMITS.itemChars,
    maxUseCases: options.maxUseCases ?? DEFAULT_LIMITS.maxUseCases,
    maxLimits: options.maxLimits ?? DEFAULT_LIMITS.maxLimits,
    maxInputs: options.maxInputs ?? DEFAULT_LIMITS.maxInputs,
  };
}

export function oneLine(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

export function safeDiscoveryText(value: unknown, maxChars: number): string {
  return oneLine(safeDisplayString(value, { maxValueChars: maxChars }));
}

function ensurePeriod(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0 || /[.!?]$/.test(trimmed)) {
    return trimmed;
  }

  return `${trimmed}.`;
}

function dropTrailingCaveats(value: string): string {
  return value
    .replace(/\s+without\b.*$/i, "")
    .replace(/\s+with strict\b.*$/i, "")
    .replace(/\s+while preserving\b.*$/i, "")
    .replace(/\s+and emit evidence-backed\b.*$/i, "")
    .replace(/\s+and local\b.*$/i, "")
    .replace(/\s+or finding generation\b.*$/i, "")
    .trim();
}

function humanWord(value: string): string {
  return ACRONYMS.get(value) ?? value;
}

function humanizeSubjectFromName(name: string, prefixes: readonly string[]): string {
  let subject = name;
  for (const prefix of prefixes) {
    if (subject.startsWith(prefix)) {
      subject = subject.slice(prefix.length);
      break;
    }
  }

  return subject
    .split("_")
    .filter((part) => part.length > 0 && part !== "local")
    .map(humanWord)
    .join(" ")
    .trim();
}

function derivedSummaryFromName(metadata: Pick<SkillMetadata, "name" | "category">): string | undefined {
  const subject = SUBJECT_OVERRIDES.get(metadata.name);
  const category = metadata.category;

  if (metadata.name.startsWith("parse_")) {
    return `Parse ${subject ?? humanizeSubjectFromName(metadata.name, ["parse_"])}.`;
  }

  if (metadata.name.startsWith("review_")) {
    return `Review ${subject ?? `${humanizeSubjectFromName(metadata.name, ["review_"])} signals`}.`;
  }

  if (metadata.name.startsWith("score_")) {
    return `Score ${subject ?? `${humanizeSubjectFromName(metadata.name, ["score_"])} review attention`}.`;
  }

  if (metadata.name.startsWith("generate_")) {
    return `Generate ${subject ?? `${humanizeSubjectFromName(metadata.name, ["generate_"])} output`}.`;
  }

  if (metadata.name.startsWith("export_")) {
    return `Export ${subject ?? humanizeSubjectFromName(metadata.name, ["export_"])}.`;
  }

  if (metadata.name.startsWith("normalize_")) {
    return `Normalize ${subject ?? humanizeSubjectFromName(metadata.name, ["normalize_"])}.`;
  }

  if (metadata.name.startsWith("lookup_")) {
    return `Lookup ${subject ?? humanizeSubjectFromName(metadata.name, ["lookup_"])}.`;
  }

  if (metadata.name.startsWith("extract_")) {
    return `Extract ${subject ?? humanizeSubjectFromName(metadata.name, ["extract_"])}.`;
  }

  if (category === "reviewer") {
    return `Review ${subject ?? humanizeSubjectFromName(metadata.name, ["review_"])} signals.`;
  }

  return undefined;
}

function compactDescriptionSummary(metadata: Pick<SkillMetadata, "name" | "category" | "description">): string {
  const derived = derivedSummaryFromName(metadata);
  if (derived !== undefined) {
    return derived;
  }

  return ensurePeriod(dropTrailingCaveats(metadata.description));
}

function normalizeList(value: readonly string[] | undefined, maxItems: number, maxChars: number): readonly string[] {
  if (!value || value.length === 0) {
    return [];
  }

  return value
    .slice(0, maxItems)
    .map((entry) => safeDiscoveryText(entry, maxChars))
    .filter((entry) => entry.length > 0);
}

function splitLimitPhrase(value: string): string[] {
  return value
    .replace(/\.$/, "")
    .replace(/\bor\b/gi, ",")
    .replace(/\band\b/gi, ",")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function limitSentenceFromPhrase(value: string): string {
  const cleaned = value
    .replace(/^performing\s+/i, "")
    .replace(/^perform\s+/i, "")
    .replace(/^validating\s+/i, "validate ")
    .replace(/^verifying\s+/i, "verify ")
    .replace(/^exposing\s+/i, "expose ")
    .replace(/^installing\s+/i, "install ")
    .replace(/^fetching\s+/i, "retrieve ")
    .replace(/^determining\s+/i, "determine ")
    .replace(/^generating\s+/i, "generate ")
    .replace(/^finding generation$/i, "generate findings")
    .replace(/^risk scoring$/i, "score risk")
    .replace(/^scoring risk$/i, "score risk")
    .replace(/^scoring$/i, "score risk")
    .replace(/^network access$/i, "use network access")
    .replace(/^network lookup$/i, "perform network lookups")
    .replace(/^network lookups$/i, "perform network lookups")
    .trim();

  if (/^(does not|do not|cannot)\b/i.test(cleaned)) {
    return ensurePeriod(cleaned);
  }

  return ensurePeriod(`Does not ${cleaned}`);
}

function derivedLimits(description: string): readonly string[] {
  const match = description.match(/\bwithout\s+(.+?)(?:\.|$)/i);
  if (!match) {
    return [];
  }

  return splitLimitPhrase(match[1] ?? "")
    .map(limitSentenceFromPhrase)
    .slice(0, DEFAULT_LIMITS.maxLimits);
}

function defaultUseCases(category: SkillCategory): readonly string[] {
  switch (category) {
    case "parser":
      return ["You have an artifact and want structured local observations."];
    case "transform":
      return ["You want deterministic local conversion, cleanup, or normalization."];
    case "reviewer":
      return ["You want evidence-backed review signals from parsed observations."];
    case "scoring":
      return ["You want deterministic review-attention scoring from review signals."];
    case "output":
      return ["You want local export or draft finding output from analysis results."];
    case "enrichment":
      return ["You want enrichment output subject to the skill permission model."];
  }
}

function mergedDiscovery(metadata: DiscoveryMetadata | undefined): DiscoveryMetadata {
  return metadata ?? {};
}

export function resolveSkillDiscovery(
  metadata: SkillMetadata,
  options: DiscoveryRenderLimits = {},
): ResolvedSkillDiscovery {
  const max = limits(options);
  const discovery = mergedDiscovery(metadata.discovery);
  const summarySource = discovery.summary ?? compactDescriptionSummary(metadata);
  const aboutSource = discovery.about ?? metadata.description;
  const explicitLimits = normalizeList(discovery.limits, max.maxLimits, max.itemChars);

  return {
    summary: safeDiscoveryText(summarySource, max.summaryChars),
    about: safeDiscoveryText(aboutSource, max.aboutChars),
    use_cases: normalizeList(discovery.use_cases, max.maxUseCases, max.itemChars).length > 0
      ? normalizeList(discovery.use_cases, max.maxUseCases, max.itemChars)
      : defaultUseCases(metadata.category).map((entry) => safeDiscoveryText(entry, max.itemChars)),
    limits: explicitLimits.length > 0
      ? explicitLimits
      : derivedLimits(metadata.description).map((entry) => safeDiscoveryText(entry, max.itemChars)),
  };
}

export function resolveWorkflowDiscovery(
  workflow: WorkflowDefinition,
  options: DiscoveryRenderLimits = {},
): ResolvedWorkflowDiscovery {
  const max = limits(options);
  const discovery: WorkflowDiscoveryMetadata = workflow.discovery ?? {};
  const summarySource = discovery.summary ?? ensurePeriod(dropTrailingCaveats(workflow.description));
  const aboutSource = discovery.about ?? workflow.description;
  const explicitLimits = normalizeList(discovery.limits, max.maxLimits, max.itemChars);

  return {
    summary: safeDiscoveryText(summarySource, max.summaryChars),
    about: safeDiscoveryText(aboutSource, max.aboutChars),
    use_cases: normalizeList(discovery.use_cases, max.maxUseCases, max.itemChars).length > 0
      ? normalizeList(discovery.use_cases, max.maxUseCases, max.itemChars)
      : ["You want a registered local analysis chain with stable step ordering."],
    limits: explicitLimits.length > 0
      ? explicitLimits
      : derivedLimits(workflow.description).map((entry) => safeDiscoveryText(entry, max.itemChars)),
    inputs: normalizeList(discovery.inputs, max.maxInputs, max.itemChars),
    output: discovery.output ? safeDiscoveryText(discovery.output, max.itemChars) : undefined,
  };
}

export function truncateForTable(value: string, maxChars = 72): string {
  if (value.length <= maxChars) {
    return value;
  }

  return `${value.slice(0, Math.max(0, maxChars - 1))}…`;
}

export function section(title: string, body: readonly string[]): string[] {
  if (body.length === 0) {
    return [];
  }

  return [title, "-".repeat(title.length), ...body];
}

export function bulletLines(values: readonly string[]): string[] {
  return values.map((value) => `- ${value}`);
}
