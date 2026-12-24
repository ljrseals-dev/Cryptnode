import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EvidenceStore } from "../../src/evidence/store.js";
import { ingestCisaKevEntry, ingestCveRecord } from "../../src/intelligence/advisories.js";
import { persistAdvisoryIngestion } from "../../src/intelligence/advisory-persistence.js";
import { TriageEngine, type InventorySnapshot } from "../../src/intelligence/triage.js";

function cveIngestion() {
  const record = {
    cveMetadata: { cveId: "CVE-2026-77777", datePublished: "2026-12-20T00:00:00.000Z" },
    containers: { cna: {
      providerMetadata: { shortName: "ACME" },
      affected: [{ vendor: "Acme", product: "Widget", versions: [{
        version: "1.0.0", lessThan: "2.0.0", versionType: "semver", status: "affected",
      }] }],
      metrics: [{ cvssV3_1: {
        vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        baseSeverity: "HIGH", baseScore: 8.1,
      } }],
    } },
  };
  const bytes = new TextEncoder().encode(JSON.stringify(record));
  return ingestCveRecord(record, bytes, {
    canonicalUrl: "https://www.cve.org/CVERecord?id=CVE-2026-77777",
    retrievedAt: "2026-12-24T12:00:00.000Z",
    retrievalMethod: "api",
    licenseTermsNote: "CVE record terms not independently reviewed.",
  });
}

function kevIngestion(campaignUse = "Known", retrievedAt = "2026-12-24T12:01:00.000Z") {
  const record = {
    cveID: "CVE-2026-77777",
    vendorProject: "Acme",
    product: "Widget",
    vulnerabilityName: "Acme Widget vulnerability",
    shortDescription: "Synthetic triage fixture.",
    dateAdded: "2026-12-20",
    knownRansomwareCampaignUse: campaignUse,
    requiredAction: "Apply vendor updates.",
    dueDate: "2027-01-20",
  };
  const bytes = new TextEncoder().encode(JSON.stringify(record));
  return ingestCisaKevEntry(record, bytes, {
    canonicalUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    retrievedAt,
    retrievalMethod: "manual",
    licenseTermsNote: "CISA KEV terms not independently reviewed.",
  });
}

describe("evidence-first inventory triage", () => {
  it("correlates explicit inventory, enriches CVE matches with KEV, and only emits human-review plans", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-triage-"));
    try {
      const store = await EvidenceStore.open(root);
      const cve = await persistAdvisoryIngestion(store, cveIngestion());
      const kev = await persistAdvisoryIngestion(store, kevIngestion());
      const snapshot: InventorySnapshot = {
        snapshotId: "inventory-fixture-01",
        capturedAt: "2026-12-24T12:05:00.000Z",
        source: "manual",
        limitations: ["Fixture inventory; completeness is not asserted."],
        entries: [
          {
            entryId: "widget-vulnerable",
            assetId: "asset-prod-01",
            observedAt: "2026-12-24T12:00:00.000Z",
            identity: { schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "1.5.0" },
          },
          {
            entryId: "widget-outside-range",
            assetId: "asset-prod-02",
            observedAt: "2026-12-24T12:00:00.000Z",
            identity: { schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "3.0.0" },
          },
          {
            entryId: "widget-version-unknown",
            assetId: "asset-prod-03",
            observedAt: "2026-12-24T12:00:00.000Z",
            identity: { schemaVersion: "1.0.0", name: "Widget", vendor: "Acme" },
          },
          {
            entryId: "unrelated-product",
            assetId: "asset-prod-04",
            observedAt: "2026-12-24T12:00:00.000Z",
            identity: { schemaVersion: "1.0.0", name: "Unrelated", vendor: "Other", version: "1.0.0" },
          },
        ],
      };
      const engine = new TriageEngine(store, () => new Date("2026-12-24T12:10:00.000Z"));
      const report = await engine.assessInventory(snapshot);
      expect(report).toMatchObject({
        snapshotId: "inventory-fixture-01",
        inventoryEntryCount: 4,
        advisoryEvidenceCount: 2,
        assessedPairCount: 8,
        findingCount: 6,
        omittedPairCount: 2,
      });
      const affected = report.findings.find(finding =>
        finding.assetId === "asset-prod-01" && finding.source === "cve-record");
      expect(affected).toMatchObject({
        correlationDisposition: "SOURCE_ASSERTS_AFFECTED",
        sourceListedInCisaKev: true,
        kevEvidenceIds: [kev.evidence.id],
        ransomwareCampaignUse: "Known",
        ransomwareCampaignUseAssertions: ["Known"],
        sourceSeverity: "HIGH 8.1",
        reviewPriority: "urgent-human-review",
        recommendedIntervention: "URGENT_HUMAN_REVIEW_AND_VENDOR_MITIGATION",
        decision: { outcome: "INSUFFICIENT_EVIDENCE" },
      });
      const outside = report.find(finding =>
        finding.assetId === "asset-prod-02" && finding.source === "cve-record");
      expect(outside?.correlationDisposition).toBe("OUTSIDE_SOURCE_DECLARED_AFFECTED_RANGES");
      const unknown = report.find(finding =>
        finding.assetId === "asset-prod-03" && finding.source === "cve-record");
      expect(unknown).toMatchObject({
        correlationDisposition: "PRODUCT_MATCH_VERSION_UNKNOWN",
        reviewPriority: "evidence-needed",
        recommendedIntervention: "COLLECT_EXACT_VERSION_AND_PACKAGE_ID",
      });
      expect(report.findings.every(finding => finding.decision.outcome === "INSUFFICIENT_EVIDENCE")).toBe(true);
      expect(affected?.decision.reasons).toContain("Evidence freshness has not been evaluated by policy");
      expect(report.limitations.some(item => item.includes("No remediation"))).toBe(true);
      expect(report.inventorySnapshotHash).toMatch(/^[a-f0-9]{64}$/);
      expect(report.storeVerification).toMatchObject({ evidenceCount: 2 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("preserves conflicting ransomware-campaign-use assertions across KEV snapshots", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-triage-kev-conflict-"));
    try {
      const store = await EvidenceStore.open(root);
      const cve = await persistAdvisoryIngestion(store, cveIngestion());
      const kevKnown = await persistAdvisoryIngestion(store, kevIngestion("Known", "2026-12-24T12:01:00.000Z"));
      await persistAdvisoryIngestion(store, kevIngestion("Unknown", "2026-12-24T12:02:00.000Z"));
      const report = await new TriageEngine(store).assessInventory({
        snapshotId: "inventory-kev-conflict",
        capturedAt: "2026-12-24T12:05:00.000Z",
        source: "manual",
        entries: [{
          entryId: "widget-entry",
          assetId: "asset-01",
          observedAt: "2026-12-24T12:00:00.000Z",
          identity: { schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "1.5.0" },
        }],
      });
      console.log("TRIAGE_KEV_CONFLICT_DEBUG", JSON.stringify({ cveEvidenceId: cve.evidence.id, findings: report.findings.map(finding => ({ source: finding.source, sourceEvidenceId: finding.sourceEvidenceId, advisoryId: finding.advisoryId, disposition: finding.correlationDisposition })) }));
      const cveFinding = report.findings.find(finding => finding.source === "cve-record");
      expect(cveFinding?.sourceEvidenceId).toBe(cve.evidence.id);
      expect(cveFinding?.sourceListedInCisaKev).toBe(true);
      expect(cveFinding?.kevEvidenceIds).toHaveLength(2);
      expect(cveFinding?.ransomwareCampaignUse).toBeUndefined();
      expect(cveFinding?.ransomwareCampaignUseAssertions).toEqual(["Known", "Unknown"]);
      expect(cveFinding?.limitations.some(item => item.includes("disagree"))).toBe(true);
      expect(cveFinding?.sourceEvidenceIds).toContain(kevKnown.evidence.id);
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects inventory evidence references that do not exist in the verified store", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-triage-invalid-"));
    try {
      const store = await EvidenceStore.open(root);
      const engine = new TriageEngine(store);
      await expect(engine.assessInventory({
        snapshotId: "bad-inventory",
        capturedAt: "2026-12-24T12:00:00.000Z",
        source: "manual",
        sourceEvidenceId: "missing-evidence",
        entries: [],
      })).rejects.toThrow("INVENTORY_SNAPSHOT_EVIDENCE_NOT_FOUND");
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
