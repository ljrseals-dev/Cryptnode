/**
 * Executable decision gate.
 * Outcomes: SUPPORTED | CONTRADICTED | INSUFFICIENT_EVIDENCE | NOT_ASSESSED
 * AI-generated conclusions must never upgrade themselves to verified evidence.
 */

export type DecisionOutcome =
  | "SUPPORTED"
  | "CONTRADICTED"
  | "INSUFFICIENT_EVIDENCE"
  | "NOT_ASSESSED";

export interface DecisionInput {
  subjectId: string;
  /** Original source evidence IDs (must exist for SUPPORTED). */
  sourceEvidenceIds: readonly string[];
  /** Claim IDs that are currently unresolved conflicts. */
  unresolvedConflictIds: readonly string[];
  /** True if any required hash verification failed. */
  hashVerificationFailed: boolean;
  /** True if source identity could not be verified when required. */
  sourceIdentityUnverified: boolean;
  /** True if evidence is considered stale by policy. */
  evidenceStale: boolean;
  /** True when freshness has not been evaluated by a configured policy. */
  evidenceFreshnessUnknown?: boolean;
  /** True if required fields are missing. */
  requiredFieldsMissing: boolean;
  /** True if the only supporting material is AI-generated. */
  onlyAiGenerated: boolean;
  /** True if source is explicitly untrusted. */
  sourceUntrusted: boolean;
  /** Explicit independent verification present. */
  independentVerificationPresent: boolean;
}

export interface DecisionResult {
  outcome: DecisionOutcome;
  subjectId: string;
  reasons: readonly string[];
  decidedAt: string;
  policyVersion: string;
}

export const DECISION_POLICY_VERSION = "1.0.0";

export function evaluateDecision(input: DecisionInput): DecisionResult {
  const reasons: string[] = [];
  const decidedAt = new Date().toISOString();

  if (input.sourceEvidenceIds.length === 0) {
    reasons.push("No original source evidence exists");
  }
  if (input.sourceIdentityUnverified) {
    reasons.push("Source identity cannot be verified where required");
  }
  if (input.evidenceStale) {
    reasons.push("Evidence is stale");
  }
  if (input.evidenceFreshnessUnknown) {
    reasons.push("Evidence freshness has not been evaluated by policy");
  }
  if (input.requiredFieldsMissing) {
    reasons.push("Required fields are missing");
  }
  if (input.unresolvedConflictIds.length > 0) {
    reasons.push(`Conflicting claims remain unresolved: ${input.unresolvedConflictIds.join(", ")}`);
  }
  if (input.hashVerificationFailed) {
    reasons.push("Hash verification failed");
  }
  if (input.sourceUntrusted) {
    reasons.push("The source is untrusted");
  }
  if (input.onlyAiGenerated) {
    reasons.push("Only AI-generated conclusions present; cannot upgrade to verified evidence");
  }
  if (!input.independentVerificationPresent && input.sourceEvidenceIds.length > 0) {
    // Independent verification is required for SUPPORTED in this policy.
    reasons.push("Required independent verification is absent");
  }

  if (reasons.length > 0) {
    // Distinguish contradicted only when we have positive conflicting claims.
    if (input.unresolvedConflictIds.length > 0 && input.sourceEvidenceIds.length > 0) {
      return {
        outcome: "CONTRADICTED",
        subjectId: input.subjectId,
        reasons,
        decidedAt,
        policyVersion: DECISION_POLICY_VERSION,
      };
    }
    return {
      outcome: "INSUFFICIENT_EVIDENCE",
      subjectId: input.subjectId,
      reasons,
      decidedAt,
      policyVersion: DECISION_POLICY_VERSION,
    };
  }

  if (input.sourceEvidenceIds.length === 0) {
    return {
      outcome: "NOT_ASSESSED",
      subjectId: input.subjectId,
      reasons: ["No assessment performed"],
      decidedAt,
      policyVersion: DECISION_POLICY_VERSION,
    };
  }

  return {
    outcome: "SUPPORTED",
    subjectId: input.subjectId,
    reasons: ["All required evidence and independent verification present"],
    decidedAt,
    policyVersion: DECISION_POLICY_VERSION,
  };
}
