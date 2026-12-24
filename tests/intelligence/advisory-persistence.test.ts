import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EvidenceStore } from "../../src/evidence/store.js";
import { ingestCisaKevEntry, ingestCveRecord, type AdvisoryIngestionContext } from "../../src/intelligence/advisories.js";
import { correlatePersistedAdvisory, persistAdvisoryIngestion } from "../../src/intelligence/advisory-persistence.js";

function cisaIngestion(retrievalMethod: AdvisoryIngestionContext["retrievalMethod"]) {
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
    ...(retrievalMethod ? { retrievalMethod } : {}),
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
      expect(persisted.claims).toHaveLength(3);
      expect(persisted.claims.find(claim => claim.sourcePath === "knownRansomwareCampaignUse")).toMatchObject({
        sourceEvidenceId: persisted.evidence.id,
        sourceName: ingestion.advisory.publisher,
        kind: "ransomware-campaign-use",
        verification: "source-reported",
      });
      expect(persisted.claims.find(claim => claim.kind === "exploited-vulnerability")).toMatchObject({
        sourcePath: "cveID", value: "listed-in-cisa-kev-catalog",
      });
      const storedBytes = await store.readEvidence(persisted.evidence.id);
      expect(Buffer.from(storedBytes!.bytes)).toEqual(Buffer.from(ingestion.rawRecordBytes));
      const firstVerification = await store.verify();
      expect(firstVerification).toMatchObject({ eventCount: 4, evidenceCount: 1, claimCount: 3 });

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

  it("persists CVE 5.x version ranges and explicit fixed boundaries as attributed claims", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-advisory-version-claims-"));
    try {
      const store = await EvidenceStore.open(root);
      const record = {
        cveMetadata: { cveId: "CVE-2026-22222", datePublished: "2026-12-20T00:00:00.000Z" },
        containers: { cna: {
          providerMetadata: { shortName: "ACME" },
          affected: [{ vendor: "Acme", product: "Widget", versions: [{
            version: "1.0.0", lessThan: "2.0.0", versionType: "semver", status: "affected",
          }] }],
          metrics: [{ cvssV3_1: {
            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            baseSeverity: "CRITICAL", baseScore: 9.8,
          } }],
        } },
      };
      const bytes = new TextEncoder().encode(JSON.stringify(record));
      const ingestion = ingestCveRecord(record, bytes, {
        canonicalUrl: "https://www.cve.org/CVERecord?id=CVE-2026-22222",
        retrievedAt: "2026-12-24T12:00:00.000Z",
        retrievalMethod: "api",
        licenseTermsNote: "CVE record terms not independently reviewed.",
      });
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      const kinds = persisted.claims.map(claim => claim.kind);
      expect(kinds).toContain("cvss-vector");
      expect(kinds).toContain("severity");
      expect(kinds).toContain("version-range");
      expect(kinds).toContain("fixed-version");
      const rangeClaim = persisted.claims.find(claim => claim.kind === "version-range");
      expect(rangeClaim).toMatchObject({
        sourcePath: "versionRanges[0]",
        sourceEvidenceId: persisted.evidence.id,
        verification: "source-reported",
      });
      const fixedClaim = persisted.claims.find(claim => claim.kind === "fixed-version");
      expect(fixedClaim).toMatchObject({
        sourcePath: "versionRanges[0].versionEndExcluding",
        value: { product: "Acme:Widget", version: "2.0.0", versionType: "semver" },
      });
      expect(await store.verify()).toMatchObject({ eventCount: 5, claimCount: 4, evidenceCount: 1 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("reconstructs and correlates an advisory using only durable evidence metadata and claims", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-persisted-correlation-"));
    try {
      const store = await EvidenceStore.open(root);
      const record = {
        cveMetadata: { cveId: "CVE-2026-33333", datePublished: "2026-12-20T00:00:00.000Z" },
        containers: { cna: {
          providerMetadata: { shortName: "ACME" },
          affected: [{ vendor: "Acme", product: "Widget", versions: [{
            version: "1.0.0", lessThan: "2.0.0", versionType: "semver", status: "affected",
          }] }],
        } },
      };
      const bytes = new TextEncoder().encode(JSON.stringify(record));
      const ingestion = ingestCveRecord(record, bytes, {
        canonicalUrl: "https://www.cve.org/CVERecord?id=CVE-2026-33333",
        retrievedAt: "2026-12-24T12:00:00.000Z",
        retrievalMethod: "api",
        licenseTermsNote: "CVE record terms not independently reviewed.",
      });
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      const correlation = await correlatePersistedAdvisory(store, persisted.evidence.id, {
        schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "1.5.0",
      });
      expect(correlation.evidenceId).toBe(persisted.evidence.id);
      expect(correlation.correlation.disposition).toBe("SOURCE_ASSERTS_AFFECTED");
      expect(correlation.correlation.sourceRecordSha256).toBe(ingestion.advisory.rawRecordSha256);
      expect(correlation.correlation.identityVendor).toBe("Acme");
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("refuses persisted correlation when the original evidence blob is modified", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-persisted-correlation-tamper-"));
    try {
      const store = await EvidenceStore.open(root);
      const ingestion = cisaIngestion("api");
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      const blobPath = join(root, "blobs", "sha256", persisted.evidence.contentHash.slice(0, 2), persisted.evidence.contentHash);
      await writeFile(blobPath, "tampered after ingestion");
      await expect(correlatePersistedAdvisory(store, persisted.evidence.id, {
        schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "1.2.3",
      })).rejects.toThrow("STORE_BLOB_INTEGRITY_FAILED");
      await store.close();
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
