import { describe, expect, it } from "vitest";
import { preserveConflictingClaims } from "../../src/intelligence/claims.js";

describe("conflicting intelligence claims", () => {
  it("preserves competing CVSS claims for the same CVE", () => {
    const claims = [
      { id: "a", subjectId: "CVE-2099-0001", kind: "cvss-vector" as const, value: "8.1", sourceEvidenceId: "e1", sourceName: "Vendor A", observedAt: "2026-01-01T00:00:00Z", verification: "source-reported" as const },
      { id: "b", subjectId: "CVE-2099-0001", kind: "cvss-vector" as const, value: "6.5", sourceEvidenceId: "e2", sourceName: "Vendor B", observedAt: "2026-01-02T00:00:00Z", verification: "source-reported" as const }
    ];
    expect(preserveConflictingClaims(claims, "CVE-2099-0001", "cvss-vector")).toHaveLength(2);
  });
});
