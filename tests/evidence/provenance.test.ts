import { describe, expect, it } from "vitest";
import { sha256Hex, verifyIntegrity, validateEvidenceRecord } from "../../src/evidence/provenance.js";

describe("evidence provenance", () => {
  it("verifies byte integrity without claiming truth", () => {
    const bytes = new TextEncoder().encode("source record");
    expect(verifyIntegrity({ contentHash: sha256Hex(bytes) }, bytes)).toBe(true);
    expect(verifyIntegrity({ contentHash: sha256Hex(bytes) }, new TextEncoder().encode("changed"))).toBe(false);
  });
  it("rejects malformed confidence and digest", () => {
    const errors = validateEvidenceRecord({
      id: "e1", sourceUrl: "https://example.invalid/advisory", sourceOrganization: "example",
      acquiredAt: "2026-01-01T00:00:00Z", contentHash: "bad", licenseStatus: "unknown",
      retrievalMethod: "unknown", verificationState: "unverified", relatedCves: [],
      relatedCwes: [], relatedTechnologies: [], confidence: 1.5, limitations: []
    });
    expect(errors).toContain("confidence must be between 0 and 1");
    expect(errors).toContain("contentHash must be a SHA-256 hex digest");
  });
});
