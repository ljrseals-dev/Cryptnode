import { describe, it, expect } from "vitest";
import { evaluateDecision, type DecisionInput } from "../../src/intelligence/decision-gate.js";
import { isValidCveId, isValidCweId, assertCveId } from "../../src/intelligence/models/index.js";

function base(overrides: Partial<DecisionInput> = {}): DecisionInput {
  return {
    subjectId: "CVE-2024-1234",
    sourceEvidenceIds: ["ev-1"],
    unresolvedConflictIds: [],
    hashVerificationFailed: false,
    sourceIdentityUnverified: false,
    evidenceStale: false,
    requiredFieldsMissing: false,
    onlyAiGenerated: false,
    sourceUntrusted: false,
    independentVerificationPresent: true,
    ...overrides,
  };
}

describe("decision gate", () => {
  it("returns SUPPORTED when all gates pass", () => {
    const r = evaluateDecision(base());
    expect(r.outcome).toBe("SUPPORTED");
  });

  it("returns INSUFFICIENT_EVIDENCE when no source evidence", () => {
    const r = evaluateDecision(base({ sourceEvidenceIds: [], independentVerificationPresent: false }));
    expect(r.outcome).toBe("INSUFFICIENT_EVIDENCE");
    expect(r.reasons.some((x) => x.includes("No original source evidence"))).toBe(true);
  });

  it("returns INSUFFICIENT_EVIDENCE for AI-only conclusions", () => {
    const r = evaluateDecision(
      base({ onlyAiGenerated: true, sourceEvidenceIds: [], independentVerificationPresent: false }),
    );
    expect(r.outcome).toBe("INSUFFICIENT_EVIDENCE");
    expect(r.reasons.some((x) => x.includes("AI-generated"))).toBe(true);
  });

  it("returns CONTRADICTED when unresolved conflicts exist with evidence", () => {
    const r = evaluateDecision(
      base({ unresolvedConflictIds: ["claim-a", "claim-b"], independentVerificationPresent: true }),
    );
    expect(r.outcome).toBe("CONTRADICTED");
  });

  it("does not treat unassessed evidence freshness as fresh", () => {
    const r = evaluateDecision(base({ evidenceFreshnessUnknown: true }));
    expect(r.outcome).toBe("INSUFFICIENT_EVIDENCE");
    expect(r.reasons).toContain("Evidence freshness has not been evaluated by policy");
  });

  it("returns INSUFFICIENT_EVIDENCE on hash failure", () => {
    const r = evaluateDecision(base({ hashVerificationFailed: true }));
    expect(r.outcome).toBe("INSUFFICIENT_EVIDENCE");
  });
});

describe("identifier validation", () => {
  it("accepts valid CVE/CWE", () => {
    expect(isValidCveId("CVE-2024-12345")).toBe(true);
    expect(isValidCweId("CWE-79")).toBe(true);
    expect(() => assertCveId("CVE-2024-12345")).not.toThrow();
  });

  it("rejects malformed identifiers", () => {
    expect(isValidCveId("CVE-24-1")).toBe(false);
    expect(isValidCweId("CWE")).toBe(false);
    expect(() => assertCveId("not-a-cve")).toThrow();
  });
});
