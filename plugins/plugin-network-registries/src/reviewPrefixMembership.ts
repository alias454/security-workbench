import type { EvidenceRecord, JsonObject, JsonValue, SignalRecord, Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import type { IpPrefixMembershipResult, LookupIpPrefixMembershipLocalOutput } from "./lookupIpPrefixMembershipLocal.js";

type ReviewRecord = Record<string, unknown>;
type Confidence = "confirmed" | "high" | "medium" | "low" | "unknown";
type Severity = "informational" | "low" | "medium" | "high" | "critical";

export interface PrefixMembershipReviewOutput {
  readonly artifact: {
    readonly id: "artifact_prefix_membership_review";
    readonly type: "prefix_membership_review";
    readonly source_artifact_id: string | null;
    readonly source_artifact_type: string | null;
  };
  readonly observed: {
    readonly source_transform: "lookup_ip_prefix_membership_local";
    readonly source_warning_count: number;
    readonly reviewed_candidate_count: number;
    readonly matched_candidate_count: number;
    readonly unmatched_candidate_count: number;
    readonly multiple_match_candidate_count: number;
    readonly origin_conflict_candidate_count: number;
    readonly origin_asn_concentration_count: number;
    readonly concentrated_origin_asns: readonly string[];
    readonly evidence_count: number;
    readonly signal_count: number;
    readonly limitations: readonly string[];
  };
  readonly evidence: readonly EvidenceRecord[];
  readonly signals: readonly SignalRecord[];
  readonly warnings: readonly string[];
}

interface ParsedPrefixMembershipLookupForReview {
  readonly artifact: {
    readonly id?: string;
    readonly type?: string;
  };
  readonly observed: LookupIpPrefixMembershipLocalOutput["observed"];
  readonly results: readonly IpPrefixMembershipResult[];
  readonly warnings?: readonly string[];
}

const CONCENTRATION_THRESHOLD = 2;

const LIMITATIONS = [
  "Reviews local IP prefix membership lookup output only.",
  "Does not perform live RIR, RDAP, DNS, BGP, RPKI, provider, routing, reachability, or reputation checks.",
  "Does not classify candidates, prefixes, ASNs, or origin observations as malicious, benign, routed, hijacked, owned, or policy compliant.",
  "Origin ASN concentration signals are local observation clusters, not attribution or infrastructure-control conclusions.",
] as const;

function isRecord(value: unknown): value is ReviewRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJsonString(input: string): unknown {
  try {
    return JSON.parse(input) as unknown;
  } catch {
    throw new Error("review_prefix_membership input must be lookup_ip_prefix_membership_local output JSON or a JSON run result");
  }
}

function childRecord(record: ReviewRecord, key: string): ReviewRecord | undefined {
  const value = record[key];
  return isRecord(value) ? value : undefined;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function numberOrZero(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function recordArray(value: unknown): ReviewRecord[] {
  return Array.isArray(value) ? value.filter(isRecord) : [];
}

function evidenceValue(value: unknown): JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    Array.isArray(value) ||
    isRecord(value)
  ) {
    return value as JsonValue;
  }

  return String(value);
}

function looksLikePrefixMembershipResult(value: ReviewRecord): boolean {
  return typeof value.normalized_value === "string" && typeof value.matched === "boolean";
}

function unwrapInput(input: unknown): ParsedPrefixMembershipLookupForReview {
  const parsed = typeof input === "string" ? parseJsonString(input) : input;
  const candidate = isRecord(parsed) && isRecord(parsed.output) ? parsed.output : parsed;

  if (!isRecord(candidate)) {
    throw new Error("review_prefix_membership input must be an object");
  }

  const artifact = childRecord(candidate, "artifact");
  const observed = childRecord(candidate, "observed");
  if (!artifact || artifact.type !== "ip_prefix_membership_lookup" || !observed) {
    throw new Error("review_prefix_membership input must be lookup_ip_prefix_membership_local output with artifact.type ip_prefix_membership_lookup");
  }

  if (isRecord(parsed) && isRecord(parsed.skill) && parsed.skill.name !== "lookup_ip_prefix_membership_local") {
    throw new Error("review_prefix_membership JSON run result skill.name must be lookup_ip_prefix_membership_local");
  }

  const results = recordArray(candidate.results)
    .filter(looksLikePrefixMembershipResult)
    .map((entry) => entry as unknown as IpPrefixMembershipResult);

  return {
    artifact: {
      id: stringOrNull(artifact.id) ?? undefined,
      type: "ip_prefix_membership_lookup",
    },
    observed: observed as LookupIpPrefixMembershipLocalOutput["observed"],
    results,
    warnings: stringArray(candidate.warnings),
  };
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((left, right) => left.localeCompare(right));
}

function candidateValue(result: IpPrefixMembershipResult): string {
  return result.normalized_value || result.value;
}

function createEvidenceBuilder(sourceArtifactId: string | null) {
  const evidence: EvidenceRecord[] = [];

  function addEvidence(
    type: string,
    path: string,
    value: unknown,
    description: string,
    valueKind: EvidenceRecord["value_kind"] = "metadata",
  ): string {
    const id = `evidence_prefix_membership_review_${String(evidence.length + 1).padStart(3, "0")}`;
    evidence.push({
      id,
      type,
      artifact_ref: sourceArtifactId ?? undefined,
      path,
      value: evidenceValue(value),
      value_kind: valueKind,
      description,
    });
    return id;
  }

  return { evidence, addEvidence };
}

function createSignalBuilder(sourceArtifactId: string | null) {
  const signals: SignalRecord[] = [];

  function addSignal(
    type: string,
    summary: string,
    evidenceRefs: readonly string[],
    observed: JsonObject,
    severity: Severity = "informational",
    confidence: Confidence = "confirmed",
  ): void {
    signals.push({
      id: `signal_prefix_membership_review_${String(signals.length + 1).padStart(3, "0")}`,
      type,
      summary,
      severity,
      confidence,
      artifact_refs: sourceArtifactId === null ? [] : [sourceArtifactId],
      evidence_refs: evidenceRefs,
      observed,
      tags: ["network_registry", "local_lookup", "prefix_membership"],
    });
  }

  return { signals, addSignal };
}

function originAsnsForResult(result: IpPrefixMembershipResult): string[] {
  return uniqueSorted(result.matches.flatMap((match) => match.origin_asns));
}

function concentratedOriginAsns(results: readonly IpPrefixMembershipResult[]): { asn: string; values: string[] }[] {
  const byAsn = new Map<string, Set<string>>();

  for (const result of results) {
    if (!result.matched) {
      continue;
    }

    for (const asn of originAsnsForResult(result)) {
      const values = byAsn.get(asn) ?? new Set<string>();
      values.add(candidateValue(result));
      byAsn.set(asn, values);
    }
  }

  return [...byAsn.entries()]
    .map(([asn, values]) => ({ asn, values: [...values].sort((left, right) => left.localeCompare(right)) }))
    .filter((entry) => entry.values.length >= CONCENTRATION_THRESHOLD)
    .sort((left, right) => left.asn.localeCompare(right.asn));
}

function buildReview(input: ParsedPrefixMembershipLookupForReview): PrefixMembershipReviewOutput {
  const sourceArtifactId = input.artifact.id ?? null;
  const { evidence, addEvidence } = createEvidenceBuilder(sourceArtifactId);
  const { signals, addSignal } = createSignalBuilder(sourceArtifactId);

  const unmatchedResults = input.results.filter((result) => !result.matched);
  const multipleMatchResults = input.results.filter((result) => result.match_count > 1);
  const originConflictResults = input.results.filter((result) => result.matches.some((match) => match.origin_conflict));
  const concentratedAsns = concentratedOriginAsns(input.results);

  if (unmatchedResults.length > 0) {
    const values = unmatchedResults.map(candidateValue);
    const evidenceRef = addEvidence(
      "prefix_membership.unmatched_candidates",
      "$.observed.unmatched_values",
      values,
      "Candidate IP addresses or prefixes did not match local registry prefix records.",
    );
    addSignal(
      "network.prefix.unmatched_candidate_observed",
      "One or more candidate IP addresses or prefixes did not match the local registry snapshot.",
      [evidenceRef],
      { unmatched_count: unmatchedResults.length, values },
    );
  }

  if (multipleMatchResults.length > 0) {
    const values = multipleMatchResults.map((result) => ({ value: candidateValue(result), match_count: result.match_count }));
    const evidenceRef = addEvidence(
      "prefix_membership.multiple_matches",
      "$.observed.candidates_with_multiple_matches_count",
      values,
      "Candidate IP addresses or prefixes matched multiple local registry prefix records.",
    );
    addSignal(
      "network.prefix.multiple_matches_observed",
      "One or more candidates matched multiple local registry prefixes; most-specific match selection was used.",
      [evidenceRef],
      { candidate_count: multipleMatchResults.length, values },
      "low",
    );
  }

  if (originConflictResults.length > 0) {
    const values = originConflictResults.map((result) => ({ value: candidateValue(result), origin_asns: originAsnsForResult(result) }));
    const evidenceRef = addEvidence(
      "prefix_membership.origin_conflict_matches",
      "$.observed.candidates_with_origin_conflict_match_count",
      values,
      "Candidate matches included local prefix records with conflicting origin ASN observations.",
    );
    addSignal(
      "network.prefix.origin_conflict_match_observed",
      "One or more candidates matched local prefix records with conflicting origin ASN observations.",
      [evidenceRef],
      { candidate_count: originConflictResults.length, values },
      "low",
    );
  }

  if (concentratedAsns.length > 0) {
    const evidenceRef = addEvidence(
      "prefix_membership.origin_asn_concentration",
      "$.results[*].matches[*].origin_asns",
      concentratedAsns,
      "Multiple candidate observations matched local prefix records associated with the same origin ASN.",
    );
    addSignal(
      "network.prefix.origin_asn_concentration_observed",
      "Multiple candidate observations matched local prefix records associated with the same origin ASN.",
      [evidenceRef],
      { threshold: CONCENTRATION_THRESHOLD, origin_asns: concentratedAsns },
      "low",
    );
  }

  const sourceWarnings = input.warnings ?? [];
  const warnings = sourceWarnings.length > 0
    ? [`Source lookup emitted ${sourceWarnings.length} warning(s); review output preserves source_warning_count only.`]
    : [];

  return {
    artifact: {
      id: "artifact_prefix_membership_review",
      type: "prefix_membership_review",
      source_artifact_id: sourceArtifactId,
      source_artifact_type: input.artifact.type ?? null,
    },
    observed: {
      source_transform: "lookup_ip_prefix_membership_local",
      source_warning_count: sourceWarnings.length,
      reviewed_candidate_count: input.results.length,
      matched_candidate_count: numberOrZero(input.observed.matched_candidate_count),
      unmatched_candidate_count: unmatchedResults.length,
      multiple_match_candidate_count: multipleMatchResults.length,
      origin_conflict_candidate_count: originConflictResults.length,
      origin_asn_concentration_count: concentratedAsns.length,
      concentrated_origin_asns: concentratedAsns.map((entry) => entry.asn),
      evidence_count: evidence.length,
      signal_count: signals.length,
      limitations: LIMITATIONS,
    },
    evidence,
    signals,
    warnings,
  };
}

export function reviewPrefixMembership(input: unknown): PrefixMembershipReviewOutput {
  return buildReview(unwrapInput(input));
}

export const reviewPrefixMembershipSkill: Skill<unknown, PrefixMembershipReviewOutput> = {
  metadata: {
    name: "review_prefix_membership",
    version: "0.1.0",
    category: "reviewer",
    description: "Review local IP prefix membership lookup output for unmatched candidates, ambiguous matches, origin conflicts, and local origin ASN concentration.",
    execution: {
      mode: "local_only",
      network_access: "none",
      deterministic: true,
    },
    permissions: localOnlyPermissions,
    exposure: {
      surfaces: ["cli", "api", "web", "mcp"],
      default_exposure: "enabled",
      hosted_default: "allowlist_only",
      requires_authentication: true,
      rate_limit_recommended: true,
      audit_required: true,
      max_input_mb: 2,
      risk: "low",
      rationale: [
        "Reviews attacker-controlled IP address or prefix lookup output against user-provided local registry observations.",
        "Does not perform network access, persistence, external binary execution, live registry checks, reputation checks, scoring, or finding generation.",
        "Hosted exposure remains allowlist-only because candidate IP lists and local registry snapshots can disclose sensitive infrastructure or detection policy.",
      ],
    },
  },

  run(input: unknown) {
    return reviewPrefixMembership(input);
  },
};
