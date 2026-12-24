import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EvidenceStore } from "../../src/evidence/store.js";
import { ingestCisaKevEntry, type AdvisoryIngestionContext } from "../../src/intelligence/advisories.js";
import { persistAdvisoryIngestion } from "../../src/intelligence/advisory-persistence.js";

function cisaIngestion(retrievalMethod: AdvisoryIngestionContext["retrievalMethod"] = "api") {
  const record = {
    cveID: "CVE-2026-11111",
    vendorProject: "Acme",
    product: "Widget",
    dateAdded: "2026-12-20T00:00:00.000Z",
    knownRansomwareCampaignUse: "Known",
    requiredAction: "Apply vendor updates.",
    dueDate: "2027-01-20T00:00:00.000Z",
  };
  const rawRecordBytes = new TextEncoder().encode(JSON.stringify(record));
  const context: AdvisoryIngestionContext = {
    canonicalUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    retrievedAt: "2026-12-24T12:00:00.000Z",
    retrievalMethod,
    licenseTermsNote: "Terms not independently reviewed by this fixture.",
  };
  return ingestCisaKevEntry(record, rawRecordBytes, context);
}

describe("advisory ingestion persistence", () => {
  it("persists exact source bytes before attributed source claims and is retry-idempotent", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-advisory-persist-"));
    try {
      const store = await EvidenceStore.open(root);
      const ingestion = cisaIngestion("api");
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      expect(persisted.evidence).toMatchObject({
        sourceUrl: ingestion.advisory.canonicalUrl,
        sourceOrganization: ingestion.advisory.publisher,
        contentHash: ingestion.advisory.rawRecordSha256,
        licenseStatus: "unknown",
        retrievalMethod: "api",
        verificationState: "source-reported",
        relatedCves: ["CVE-2026-11111"],
        relatedTechnologies: ["Acme:Widget"],
        confidence: 0,
      });
      expect(persisted.claims).toHaveLength(2);
      expect(persisted.claims[0]).toMatchObject({
        sourceEvidenceId: persisted.evidence.id,
        sourceName: ingestion.advisory.publisher,
        sourcePath: "knownRansomwareCampaignUse",
        verification: "source-reported",
      });
      const storedBytes = await store.readEvidence(persisted.evidence.id);
      expect(Buffer.from(storedBytes!.bytes)).toEqual(Buffer.from(ingestion.rawRecordBytes));
      const firstVerification = await store.verify();
      expect(firstVerification).toMatchObject({ eventCount: 3, evidenceCount: 1, claimCount: 2 });

      const retry = await persistAdvisoryIngestion(store, ingestion);
      expect(retry.evidence.id).toBe(persisted.evidence.id);
      expect(retry.claims.map(claim => claim.id)).toEqual(persisted.claims.map(claim => claim.id));
      expect(await store.verify()).toMatchObject({ eventCount: 3, evidenceCount: 1, claimCount: 2 });
      await store.close();

      const reopened = await EvidenceStore.open(root);
      expect(reopened.listClaims("CVE-2026-11111")).toHaveLength(2);
      expect(await reopened.verify()).toMatchObject({ eventCount: 3, evidenceCount: 1, claimCount: 2 });
      await reopened.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects a mutated byte payload before persisting evidence or claims", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-advisory-persist-tamper-"));
    try {
      const store = await EvidenceStore.open(root);
      const ingestion = cisaIngestion("api");
      const tampered = {
        ...ingestion,
        rawRecordBytes: new TextEncoder().encode("tampered source bytes"),
      };
      await expect(persistAdvisoryIngestion(store, tampered)).rejects.toThrow("STORE_CONTENT_HASH_MISMATCH");
      expect(await store.verify()).toMatchObject({ eventCount: 0, evidenceCount: 0, claimCount: 0 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("retains an unknown retrieval method and legal terms as explicit limitations", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-advisory-persist-unknown-"));
    try {
      const store = await EvidenceStore.open(root);
      const ingestion = cisaIngestion(undefined);
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      expect(persisted.evidence.retrievalMethod).toBe("unknown");
      expect(persisted.evidence.licenseStatus).toBe("unknown");
      expect(persisted.evidence.limitations.some(item => item.includes("Retrieval method was not supplied"))).toBe(true);
      expect(persisted.evidence.limitations.some(item => item.includes("without legal interpretation"))).toBe(true);
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
