/** Source claims are assertions; conflicting values must remain visible. */
export type ClaimKind = "cvss-vector" | "severity" | "affected-version" | "exploit-status" | "exploited-vulnerability" | "ransomware-campaign-use" | "remediation" | "fixed-version" | "version-range";
export interface IntelligenceClaim<T = unknown> {
  id: string; subjectId: string; kind: ClaimKind; value: T;
  sourceEvidenceId: string; sourceName: string; sourcePath?: string; observedAt: string;
  verification: "unverified" | "source-reported" | "independently-verified" | "disputed";
}

/**
 * Append-only human/system adjudication event. It references claims but never
 * edits or deletes the original source assertions.
 */
export interface ClaimResolution {
  id: string;
  subjectId: string;
  kind: ClaimKind;
  claimIds: readonly string[];
  outcome: "resolved" | "unresolved";
  selectedClaimId?: string;
  rationale: string;
  decidedBy: string;
  decidedAt: string;
}

export function preserveConflictingClaims<T>(claims: readonly IntelligenceClaim<T>[], subjectId: string, kind: ClaimKind): IntelligenceClaim<T>[] {
  return claims.filter((claim) => claim.subjectId === subjectId && claim.kind === kind);
}
