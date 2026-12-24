/** Source claims are assertions; conflicting values must remain visible. */
export type ClaimKind = "cvss-vector" | "severity" | "affected-version" | "exploit-status" | "remediation";
export interface IntelligenceClaim<T = unknown> {
  id: string; subjectId: string; kind: ClaimKind; value: T;
  sourceEvidenceId: string; sourceName: string; observedAt: string;
  verification: "unverified" | "source-reported" | "independently-verified" | "disputed";
}
export function preserveConflictingClaims<T>(claims: readonly IntelligenceClaim<T>[], subjectId: string, kind: ClaimKind): IntelligenceClaim<T>[] {
  return claims.filter((claim) => claim.subjectId === subjectId && claim.kind === kind);
}
