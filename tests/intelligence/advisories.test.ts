import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ingestCisaKevEntry,
  ingestCveRecord,
  ingestNvdCve,
  ingestOsvVulnerability,
  ingestVendorAdvisory,
  MAX_ADVISORY_RECORD_BYTES,
  MAX_NVD_CONFIGURATION_DEPTH,
  type AdvisoryIngestionContext,
} from "../../src/intelligence/advisories.js";

const context: AdvisoryIngestionContext = {
  canonicalUrl: "https://example.org/advisory/fixture",
  retrievedAt: "2026-12-24T12:00:00.000Z",
  retrievalMethod: "manual",
  licenseTermsNote: "Fixture only; source terms not asserted.",
};

function input(record: unknown): { record: unknown; bytes: Uint8Array } {
  return { record, bytes: new TextEncoder().encode(JSON.stringify(record)) };
}

describe("provenance-preserving advisory ingestion", () => {
  it("normalizes NVD CPE ranges and reported CVSS claims without replacing source values", () => {
    const raw = {
      cve: {
        id: "CVE-2026-10001",
        published: "2026-12-01T00:00:00.000",
        lastModified: "2026-12-02T00:00:00.000",
        descriptions: [{ lang: "en", value: "Fixture description" }],
        configurations: [{ nodes: [{ cpeMatch: [{
          criteria: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
          vulnerable: true,
          versionStartIncluding: "1.0",
          versionEndExcluding: "2.0",
        }] }] }],
        metrics: { cvssMetricV31: [{ cvssData: {
          baseScore: 8.1, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:N/AC:L"
        } }] },
      },
    };
    const { bytes } = input(raw);
    const result = ingestNvdCve(raw, bytes, context);
    expect(result.advisory.advisoryId).toBe("CVE-2026-10001");
    expect(result.advisory.versionRanges[0]).toMatchObject({
      product: "acme:widget", versionStartIncluding: "1.0", versionEndExcluding: "2.0",
    });
    expect(result.advisory.claims).toContainEqual({
      kind: "cvss-vector", value: "CVSS:3.1/AV:N/AC:L", sourcePath: "cve.metrics.cvssMetricV31.cvssData.vectorString",
    });
    expect(result.advisory.rawRecordSha256).toBe(createHash("sha256").update(bytes).digest("hex"));
  });

  it("preserves OSV package identity and version events as source assertions", () => {
    const raw = {
      id: "GHSA-fixture-0000",
      published: "2026-12-01T00:00:00Z",
      modified: "2026-12-02T00:00:00Z",
      affected: [{
        package: { ecosystem: "npm", name: "fixture-pkg" },
        versions: ["0.9.0"],
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "1.0.0" }, { fixed: "1.2.3" }] }],
      }],
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L" }],
    };
    const { bytes } = input(raw);
    const result = ingestOsvVulnerability(raw, bytes, context);
    expect(result.advisory.products).toContain("npm:fixture-pkg");
    expect(result.advisory.versionRanges).toHaveLength(2);
    expect(result.advisory.versionRanges[1]).toMatchObject({ introduced: "1.0.0", fixed: "1.2.3", rangeType: "ECOSYSTEM", versionType: "ECOSYSTEM" });
    expect(result.advisory.sourceConfidence).toBe("community-curated");
  });

  it("records CISA KEV membership without fabricating affected version ranges", () => {
    const raw = {
      cveID: "CVE-2026-10002",
      vendorProject: "Acme",
      product: "Widget",
      dateAdded: "2026-12-03",
      requiredAction: "Apply the vendor mitigation.",
      dueDate: "2026-12-31",
      knownRansomwareCampaignUse: "Unknown",
    };
    const { bytes } = input(raw);
    const result = ingestCisaKevEntry(raw, bytes, context);
    expect(result.advisory.products).toEqual(["Acme:Widget"]);
    expect(result.advisory.sourceAddedAt).toBe("2026-12-03");
    expect(result.advisory.dueDate).toBe("2026-12-31");
    expect(result.advisory.publishedAt).toBeUndefined();
    expect(result.advisory.versionRanges).toEqual([]);
    expect(result.advisory.claims).toContainEqual({
      kind: "exploited-vulnerability", value: "listed-in-cisa-kev-catalog", sourcePath: "cveID",
    });
    expect(result.advisory.claims).toContainEqual({
      kind: "ransomware-campaign-use", value: "Unknown", sourcePath: "knownRansomwareCampaignUse",
    });
  });

  it("retains CVE Program CNA affected-version and severity assertions", () => {
    const raw = {
      cveMetadata: {
        cveId: "CVE-2026-10003",
        datePublished: "2026-12-04T00:00:00Z",
        dateUpdated: "2026-12-05T00:00:00Z",
      },
      containers: { cna: {
        providerMetadata: { shortName: "ACME" },
        descriptions: [{ lang: "en", value: "Fixture" }],
        affected: [{ vendor: "Acme", product: "Widget", versions: [{
          version: "1.0", lessThan: "1.5", status: "affected", versionType: "semver",
        }] }],
        metrics: [{ cvssV3_1: { baseScore: 7.5, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:N" }, cvssV4_0: { baseScore: 8.2, baseSeverity: "HIGH", vectorString: "CVSS:4.0/AV:N" } }],
      } },
    };
    const { bytes } = input(raw);
    const result = ingestCveRecord(raw, bytes, context);
    expect(result.advisory.publisher).toBe("ACME");
    expect(result.advisory.versionRanges[0]).toMatchObject({
      product: "Acme:Widget", version: "1.0", versionEndExcluding: "1.5", status: "affected",
    });
    expect(result.advisory.claims.filter((claim) => claim.kind === "cvss-vector")).toHaveLength(2);
    expect(result.advisory.claims.some((claim) => claim.kind === "severity")).toBe(true);
  });

  it("supports an explicitly mapped vendor advisory shape", () => {
    const raw = {
      advisoryId: "ACME-2026-7",
      vendor: "Acme",
      publishedAt: "2026-12-06T00:00:00Z",
      affectedProducts: [{ product: "Widget", versionRanges: [{ introduced: "2.0", fixed: "2.1" }] }],
      severity: "Important",
      remediation: "Upgrade to the fixed release.",
    };
    const { bytes } = input(raw);
    const result = ingestVendorAdvisory(raw, bytes, context);
    expect(result.advisory.sourceIdentifier).toBe("vendor:acme");
    expect(result.advisory.products).toContain("Acme:Widget");
    expect(result.advisory.versionRanges[0]).toMatchObject({ product: "Acme:Widget", introduced: "2.0", fixed: "2.1" });
  });

  it("returns a defensive copy of exact source bytes and rejects mismatched bytes", () => {
    const raw = { advisoryId: "ACME-1", vendor: "Acme" };
    const { bytes } = input(raw);
    const result = ingestVendorAdvisory(raw, bytes, context);
    bytes[0] = 0;
    expect(result.rawRecordBytes[0]).not.toBe(0);
    expect(() => ingestVendorAdvisory(raw, new TextEncoder().encode("{}"), context)).toThrow(/parsed value/);
  });

  it("rejects invalid UTF-8 and records above the byte budget", () => {
    const raw = { advisoryId: "ACME-3", vendor: "Acme" };
    expect(() => ingestVendorAdvisory(raw, new Uint8Array([0xff]), context)).toThrow(/UTF-8 JSON/);
    expect(() => ingestVendorAdvisory(raw, new Uint8Array(MAX_ADVISORY_RECORD_BYTES + 1), context)).toThrow(/ingestion limit/);
  });

  it("bounds nested NVD configuration traversal", () => {
    const raw: Record<string, unknown> = {
      cve: { id: "CVE-2026-10004", configurations: [] },
    };
    let node: Record<string, unknown> = {};
    const root = node;
    for (let depth = 0; depth <= MAX_NVD_CONFIGURATION_DEPTH; depth += 1) {
      const child: Record<string, unknown> = {};
      node.nodes = [child];
      node = child;
    }
    (raw.cve as Record<string, unknown>).configurations = [{ nodes: [root] }];
    const bytes = new TextEncoder().encode(JSON.stringify(raw));
    expect(() => ingestNvdCve(raw, bytes, context)).toThrow(/configuration depth exceeds/);
  });

  it("fails closed on non-HTTPS canonical URLs and missing rights notes", () => {
    const raw = { advisoryId: "ACME-2", vendor: "Acme" };
    const { bytes } = input(raw);
    expect(() => ingestVendorAdvisory(raw, bytes, { ...context, canonicalUrl: "http://example.org/a" })).toThrow(/HTTPS/);
    expect(() => ingestVendorAdvisory(raw, bytes, { ...context, licenseTermsNote: "" })).toThrow(/licenseTermsNote/);
    expect(() => ingestVendorAdvisory({ ...raw, publishedAt: "not-a-date" }, new TextEncoder().encode(JSON.stringify({ ...raw, publishedAt: "not-a-date" })), context)).toThrow(/timestamp/);
  });
});
