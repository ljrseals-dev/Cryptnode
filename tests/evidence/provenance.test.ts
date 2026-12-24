import { describe, expect, it } from "vitest";
import { sha256Hex, verifyIntegrity, validateEvidenceRecord } from "../../src/evidence/provenance.js";

function validRecord(overrides: Record<string, unknown> = {}) {
  const bytes = new TextEncoder().encode("source record");
  return {
    id: "e1",
    sourceUrl: "https://example.invalid/advisory",
    sourceOrganization: "example",
    acquiredAt: "2026-01-01T00:00:00Z",
    contentHash: sha256Hex(bytes),
    licenseStatus: "unknown",
    retrievalMethod: "unknown",
    verificationState: "unverified",
    relatedCves: [],
    relatedCwes: [],
    relatedTechnologies: [],
    confidence: 0.5,
    limitations: [],
    ...overrides
  };
}

describe("evidence provenance", () => {
  it("verifies byte integrity without claiming truth", () => {
    const bytes = new TextEncoder().encode("source record");
    expect(verifyIntegrity({ contentHash: sha256Hex(bytes) }, bytes)).toBe(true);
    expect(verifyIntegrity({ contentHash: sha256Hex(bytes) }, new TextEncoder().encode("changed"))).toBe(false);
  });

  it("accepts a structurally valid source record", () => {
    expect(validateEvidenceRecord(validRecord())).toEqual([]);
  });

  it("rejects malformed confidence and digest", () => {
    const errors = validateEvidenceRecord(validRecord({ contentHash: "bad", confidence: 1.5 }));
    expect(errors).toContain("confidence must be between 0 and 1");
    expect(errors).toContain("contentHash must be a SHA-256 hex digest");
  });

  it("fails closed for non-object input instead of throwing", () => {
    expect(validateEvidenceRecord(null)).toEqual(["record must be an object"]);
    expect(validateEvidenceRecord("untrusted payload")).toEqual(["record must be an object"]);
    expect(validateEvidenceRecord([])).toEqual(["record must be an object"]);
  });

  it("rejects credential-bearing and non-HTTP source URLs", () => {
    expect(validateEvidenceRecord(validRecord({ sourceUrl: "https://user:secret@example.invalid/a" })))
      .toContain("sourceUrl must be an HTTP(S) URL without embedded credentials");
    expect(validateEvidenceRecord(validRecord({ sourceUrl: "file:///etc/passwd" })))
      .toContain("sourceUrl must be an HTTP(S) URL without embedded credentials");
  });

  it("validates required metadata, enumerations, timestamps, and string collections", () => {
    const errors = validateEvidenceRecord(validRecord({
      sourceOrganization: " ",
      acquiredAt: "not-a-date",
      publishedAt: "also-not-a-date",
      licenseStatus: "unrestricted",
      retrievalMethod: "shell",
      verificationState: "trusted",
      relatedCves: ["CVE-2026-0001", ""],
      limitations: "none"
    }));
    expect(errors).toContain("sourceOrganization is required");
    expect(errors).toContain("acquiredAt must be an ISO-compatible timestamp");
    expect(errors).toContain("publishedAt must be an ISO-compatible timestamp");
    expect(errors).toContain("licenseStatus is invalid");
    expect(errors).toContain("retrievalMethod is invalid");
    expect(errors).toContain("verificationState is invalid");
    expect(errors).toContain("relatedCves must be an array of non-empty strings");
    expect(errors).toContain("limitations must be an array of non-empty strings");
  });
});
