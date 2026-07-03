import type { EvidenceRecord, JsonObject, JsonValue, SignalRecord, Skill } from "@security-workbench/schemas";
import { localOnlyPermissions } from "./localOnlyPermissions.js";
import type { AsnMembershipResult, LookupAsnMembershipLocalOutput } from "./lookupAsnMembershipLocal.js";

type ReviewRecord = Record<string, unknown>;
type Confidence = "confirmed" | "high" | "medium" | "low" | "unknown";
type Severity = "informational" | "low" | "medium" | "high" | "critical";

export interface AsnMembershipReviewOutput {
  readonly artifact: {
    readonly id: "artifact_asn_membership_review";
    readonly type: "asn_membership_review";
    readonly source_artifact_id: string | null;
    readonly source_artifact_type: string | null;
  };
  readonly observed: {
    readonly source_transform: "lookup_asn_membership_local";
    readonly source_warning_count: number;
    readonly reviewed_asn_count: number;
    readonly matched_asn_count: number;
    readonly unmatched_asn_count: number;
    readonly allow_policy_match_count: number;
    readonly deny_policy_match_count: number;
    readonly policy_conflict_match_count: number;
    readonly asn_with_indicator_observation_count: number;
    readonly asn_with_origin_prefix_count: number;
    readonly evidence_count: number;
    readonly signal_count: number;
    readonly limitations: readonly string[];
  };
  readonly evidence: readonly EvidenceRecord[];
  readonly signals: readonly SignalRecord[];
  readonly warnings: readonly string[];
}

interface ParsedAsnMembershipLookupForReview {
  readonly artifact: {
    readonly id?: string;
    readonly type?: string;
  };
  readonly observed: LookupAsnMembershipLocalOutput["observed"];
  readonly results: readonly AsnMembershipResult[];
  readonly warnings?: readonly string[];
}

const LIMITATIONS = [
  "Reviews local ASN membership lookup output only.",
  "Allow and deny values are local policy observations, not enforcement truth, reputation, or risk conclusions.",
  "Does not perform live RIR, RDAP, DNS, BGP, RPKI, provider, routing, reachability, or reputation checks.",
  "Does not classify ASNs or indicators as malicious, benign, routed, hijacked, owned, or policy compliant.",
] as const;

function isRecord(value: unknown): value is ReviewRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJsonString(input: string): unknown {
  try {
    return JSON.parse(input) as unknown;
  } catch {
    throw new Error("review_asn_membership input must be lookup_asn_membership_local output JSON or a JSON run result");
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

function looksLikeAsnMembershipResult(value: ReviewRecord): boolean {
  return typeof value.normalized_asn === "string" && typeof value.asn_number === "number" && typeof value.matched === "boolean";
}

function unwrapInput(input: unknown): ParsedAsnMembershipLookupForReview {
  const parsed = typeof input === "string" ? parseJsonString(input) : input;
  const candidate = isRecord(parsed) && isRecord(parsed.output) ? parsed.output : parsed;

  if (!isRecord(candidate)) {
    throw new Error("review_asn_membership input must be an object");
  }

  const artifact = childRecord(candidate, "artifact");
  const observed = childRecord(candidate, "observed");
  if (!artifact || artifact.type !== "asn_membership_lookup" || !observed) {
    throw new Error("review_asn_membership input must be lookup_asn_membership_local output with artifact.type asn_membership_lookup");
  }

  if (isRecord(parsed) && isRecord(parsed.skill) && parsed.skill.name !== "lookup_asn_membership_local") {
    throw new Error("review_asn_membership JSON run result skill.name must be lookup_asn_membership_local");
  }

  const results = recordArray(candidate.results)
    .filter(looksLikeAsnMembershipResult)
    .map((entry) => entry as unknown as AsnMembershipResult);

  return {
    artifact: {
      id: stringOrNull(artifact.id) ?? undefined,
      type: "asn_membership_lookup",
    },
    observed: observed as LookupAsnMembershipLocalOutput["observed"],
    results,
    warnings: stringArray(candidate.warnings),
  };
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
    const id = `evidence_asn_membership_review_${String(evidence.length + 1).padStart(3, "0")}`;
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
      id: `signal_asn_membership_review_${String(signals.length + 1).padStart(3, "0")}`,
      type,
      summary,
      severity,
      confidence,
      artifact_refs: sourceArtifactId === null ? [] : [sourceArtifactId],
      evidence_refs: evidenceRefs,
      observed,
      tags: ["network_registry", "local_lookup", "asn_membership"],
    });
  }

  return { signals, addSignal };
}

function normalizedAsn(result: AsnMembershipResult): string {
  return result.normalized_asn || result.value;
}

function buildReview(input: ParsedAsnMembershipLookupForReview): AsnMembershipReviewOutput {
  const sourceArtifactId = input.artifact.id ?? null;
  const { evidence, addEvidence } = createEvidenceBuilder(sourceArtifactId);
  const { signals, addSignal } = createSignalBuilder(sourceArtifactId);

  const unmatchedResults = input.results.filter((result) => !result.matched);
  const allowResults = input.results.filter((result) => result.match?.policy_actions.includes("allow") ?? false);
  const denyResults = input.results.filter((result) => result.match?.policy_actions.includes("deny") ?? false);
  const policyConflictResults = input.results.filter((result) => result.match?.policy_conflict === true);
  const indicatorResults = input.results.filter((result) => (result.match?.indicators.length ?? 0) > 0);
  const originPrefixResults = input.results.filter((result) => (result.match?.origin_prefixes.length ?? 0) > 0);

  if (unmatchedResults.length > 0) {
    const values = unmatchedResults.map(normalizedAsn);
    const evidenceRef = addEvidence(
      "asn_membership.unmatched_asns",
      "$.observed.unmatched_asns",
      values,
      "Candidate ASNs did not match local registry ASN records.",
    );
    addSignal(
      "network.asn.unmatched_candidate_observed",
      "One or more candidate ASNs did not match the local registry snapshot.",
      [evidenceRef],
      { unmatched_count: unmatchedResults.length, asns: values },
    );
  }

  if (allowResults.length > 0) {
    const values = allowResults.map(normalizedAsn);
    const evidenceRef = addEvidence(
      "asn_membership.allow_policy_matches",
      "$.observed.allow_observed_match_count",
      values,
      "Candidate ASNs matched local allow policy observations.",
    );
    addSignal(
      "network.asn.allow_policy_match_observed",
      "One or more candidate ASNs matched local allow policy observations.",
      [evidenceRef],
      { asn_count: allowResults.length, asns: values },
      "informational",
    );
  }

  if (denyResults.length > 0) {
    const values = denyResults.map(normalizedAsn);
    const evidenceRef = addEvidence(
      "asn_membership.deny_policy_matches",
      "$.observed.deny_observed_match_count",
      values,
      "Candidate ASNs matched local deny policy observations.",
    );
    addSignal(
      "network.asn.deny_policy_match_observed",
      "One or more candidate ASNs matched local deny policy observations.",
      [evidenceRef],
      { asn_count: denyResults.length, asns: values },
      "low",
    );
  }

  if (policyConflictResults.length > 0) {
    const values = policyConflictResults.map((result) => ({ asn: normalizedAsn(result), actions: result.match?.policy_actions ?? [] }));
    const evidenceRef = addEvidence(
      "asn_membership.policy_conflicts",
      "$.observed.policy_conflict_match_count",
      values,
      "Candidate ASNs matched local registry records with conflicting allow and deny policy observations.",
    );
    addSignal(
      "network.asn.policy_conflict_observed",
      "One or more candidate ASNs matched local registry records with conflicting allow and deny policy observations.",
      [evidenceRef],
      { asn_count: policyConflictResults.length, values },
      "low",
    );
  }

  if (indicatorResults.length > 0) {
    const values = indicatorResults.map((result) => ({ asn: normalizedAsn(result), indicators: result.match?.indicators ?? [] }));
    const evidenceRef = addEvidence(
      "asn_membership.indicator_observations",
      "$.results[*].match.indicators",
      values,
      "Candidate ASNs had local indicator observations in the registry snapshot.",
    );
    addSignal(
      "network.asn.indicator_observations_observed",
      "One or more candidate ASNs had local indicator observations in the registry snapshot.",
      [evidenceRef],
      { asn_count: indicatorResults.length, values },
      "informational",
    );
  }

  const sourceWarnings = input.warnings ?? [];
  const warnings = sourceWarnings.length > 0
    ? [`Source lookup emitted ${sourceWarnings.length} warning(s); review output preserves source_warning_count only.`]
    : [];

  return {
    artifact: {
      id: "artifact_asn_membership_review",
      type: "asn_membership_review",
      source_artifact_id: sourceArtifactId,
      source_artifact_type: input.artifact.type ?? null,
    },
    observed: {
      source_transform: "lookup_asn_membership_local",
      source_warning_count: sourceWarnings.length,
      reviewed_asn_count: input.results.length,
      matched_asn_count: numberOrZero(input.observed.matched_asn_count),
      unmatched_asn_count: unmatchedResults.length,
      allow_policy_match_count: allowResults.length,
      deny_policy_match_count: denyResults.length,
      policy_conflict_match_count: policyConflictResults.length,
      asn_with_indicator_observation_count: indicatorResults.length,
      asn_with_origin_prefix_count: originPrefixResults.length,
      evidence_count: evidence.length,
      signal_count: signals.length,
      limitations: LIMITATIONS,
    },
    evidence,
    signals,
    warnings,
  };
}

export function reviewAsnMembership(input: unknown): AsnMembershipReviewOutput {
  return buildReview(unwrapInput(input));
}

export const reviewAsnMembershipSkill: Skill<unknown, AsnMembershipReviewOutput> = {
  metadata: {
    name: "review_asn_membership",
    version: "0.1.0",
    category: "reviewer",
    description: "Review local ASN membership lookup output for unmatched ASNs, local allow/deny observations, policy conflicts, and local indicator observations.",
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
        "Reviews attacker-controlled ASN lookup output against user-provided local registry observations.",
        "Does not perform network access, persistence, external binary execution, live registry checks, reputation checks, scoring, or finding generation.",
        "Hosted exposure remains allowlist-only because ASN lists and local registry snapshots can disclose sensitive infrastructure or detection policy.",
      ],
    },
  },

  run(input: unknown) {
    return reviewAsnMembership(input);
  },
};
