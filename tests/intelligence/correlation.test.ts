import { describe, expect, it } from "vitest";
import { compareSemVer, cpeCriteriaMatches, matchAdvisoryToIdentity } from "../../src/intelligence/correlation.js";
import { ingestCveRecord, ingestNvdCve, ingestOsvVulnerability, type AdvisoryIngestionContext } from "../../src/intelligence/advisories.js";
import type { PackageIdentity, SoftwareIdentity } from "../../src/intelligence/models/records.js";

const context: AdvisoryIngestionContext = {
  canonicalUrl: "https://example.invalid/advisory",
  retrievedAt: "2026-12-24T00:00:00Z",
  retrievalMethod: "manual",
  licenseTermsNote: "Synthetic fixture; no source terms asserted.",
};

function normalize(record: unknown, ingest: (record: unknown, bytes: Uint8Array, context: AdvisoryIngestionContext) => { advisory: any }) {
  const bytes = new TextEncoder().encode(JSON.stringify(record));
  return ingest(record, bytes, context).advisory;
}

function packageIdentity(overrides: Partial<PackageIdentity> = {}): PackageIdentity {
  return { schemaVersion: "1.0.0", name: "widget", ecosystem: "npm", version: "1.5.0", ...overrides };
}

describe("source-scoped advisory identity correlation", () => {
  it("evaluates an OSV SEMVER introduced/fixed interval without flattening its events", () => {
    const advisory = normalize({
      id: "OSV-FIXTURE-1",
      affected: [{ package: { ecosystem: "npm", name: "widget" },
        ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }] }] }],
    }, ingestOsvVulnerability);
    expect(advisory.versionRanges).toHaveLength(1);
    expect(advisory.versionRanges[0]).toMatchObject({ introduced: "1.0.0", fixed: "2.0.0", rangeType: "SEMVER", versionType: "SEMVER" });
    const inside = matchAdvisoryToIdentity(advisory, packageIdentity({ version: "1.5.0" }));
    expect(inside.disposition).toBe("SOURCE_ASSERTS_AFFECTED");
    expect(inside.sourceRecordSha256).toBe(advisory.rawRecordSha256);
    expect(inside.sourceIdentifier).toBe("osv-api-v1");
    expect(inside.rangeResults[0]?.assessment).toBe("source-asserts-affected");
    expect(matchAdvisoryToIdentity(advisory, packageIdentity({ version: "2.0.0" })).disposition)
      .toBe("OUTSIDE_SOURCE_DECLARED_AFFECTED_RANGES");
  });

  it("matches exact OSV affected versions but does not call other versions safe", () => {
    const advisory = normalize({
      id: "OSV-FIXTURE-2",
      affected: [{ package: { ecosystem: "npm", name: "widget" }, versions: ["1.2.3"] }],
    }, ingestOsvVulnerability);
    expect(matchAdvisoryToIdentity(advisory, packageIdentity({ version: "1.2.3" })).disposition).toBe("SOURCE_ASSERTS_AFFECTED");
    expect(matchAdvisoryToIdentity(advisory, packageIdentity({ version: "1.2.4" })).disposition).toBe("OUTSIDE_SOURCE_DECLARED_AFFECTED_RANGES");
  });

  it("requires exact package URLs when the source supplies a PURL namespace", () => {
    const advisory = normalize({
      id: "OSV-PURL-FIXTURE",
      affected: [{ package: {
        ecosystem: "npm", name: "@acme/widget", purl: "pkg:npm/%40acme/widget",
      }, versions: ["1.2.3"] }],
    }, ingestOsvVulnerability);
    const exact = packageIdentity({
      name: "@acme/widget", version: "1.2.3", purl: "pkg:npm/%40acme/widget",
    });
    const different = packageIdentity({
      name: "@acme/widget", version: "1.2.3", purl: "pkg:npm/%40other/widget",
    });
    const missing = packageIdentity({ name: "@acme/widget", version: "1.2.3" });
    expect(matchAdvisoryToIdentity(advisory, exact).disposition).toBe("SOURCE_ASSERTS_AFFECTED");
    expect(matchAdvisoryToIdentity(advisory, different).disposition).toBe("NO_PRODUCT_MATCH");
    expect(matchAdvisoryToIdentity(advisory, missing).disposition).toBe("PRODUCT_MATCH_VERSION_UNKNOWN");
  });

  it("keeps unsupported OSV ecosystem ranges unknown", () => {
    const advisory = normalize({
      id: "OSV-FIXTURE-3",
      affected: [{ package: { ecosystem: "npm", name: "widget" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }] }] }],
    }, ingestOsvVulnerability);
    expect(matchAdvisoryToIdentity(advisory, packageIdentity()).disposition).toBe("PRODUCT_MATCH_VERSION_UNKNOWN");
  });

  it("uses CVE 5.x versionType for explicit SemVer ranges", () => {
    const advisory = normalize({
      cveMetadata: { cveId: "CVE-2026-12345" },
      containers: { cna: { providerMetadata: { shortName: "ACME" },
        affected: [{ vendor: "Acme", product: "Widget", versions: [{
          version: "1.0.0", lessThan: "2.0.0", versionType: "semver", status: "affected",
        }] }] } },
    }, ingestCveRecord);
    const target: SoftwareIdentity = { schemaVersion: "1.0.0", name: "Widget", vendor: "Acme", version: "1.5.0" };
    expect(advisory.versionRanges[0]).toMatchObject({ introduced: "1.0.0", versionType: "semver" });
    expect(matchAdvisoryToIdentity(advisory, target).disposition).toBe("SOURCE_ASSERTS_AFFECTED");
  });

  it("does not turn a vendor/product suffix candidate into a positive package match", () => {
    const advisory = normalize({
      cveMetadata: { cveId: "CVE-2026-12346" },
      containers: { cna: { providerMetadata: { shortName: "ACME" },
        affected: [{ vendor: "Acme", product: "Widget", versions: [{
          version: "1.0.0", lessThan: "2.0.0", versionType: "semver", status: "affected",
        }] }] } },
    }, ingestCveRecord);
    const result = matchAdvisoryToIdentity(advisory, packageIdentity({ version: "1.5.0" }));
    expect(result.productMatch).toBe("candidate");
    expect(result.disposition).toBe("PRODUCT_MATCH_VERSION_UNKNOWN");
  });

  it("matches exact CPE criteria and leaves wildcard CPE version ranges unknown", () => {
    const exactCriteria = "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*";
    expect(cpeCriteriaMatches(exactCriteria, exactCriteria)).toBe(true);
    const escapedCpe = "cpe:2.3:a:acme:widget\\:lite:1.2.3:*:*:*:*:*:*:*";
    expect(cpeCriteriaMatches(escapedCpe, escapedCpe)).toBe(true);
    const exactAdvisory = normalize({
      cve: { id: "CVE-2026-12347", configurations: [{ nodes: [{ cpeMatch: [{ criteria: exactCriteria, vulnerable: true }] }] }] },
    }, ingestNvdCve);
    const target: SoftwareIdentity = {
      schemaVersion: "1.0.0", name: "widget", vendor: "acme", cpe: exactCriteria, version: "1.2.3",
    };
    expect(matchAdvisoryToIdentity(exactAdvisory, target).disposition).toBe("SOURCE_ASSERTS_AFFECTED");

    const wildcardAdvisory = normalize({
      cve: { id: "CVE-2026-12348", configurations: [{ nodes: [{ cpeMatch: [{
        criteria: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", vulnerable: true,
        versionStartIncluding: "1.0", versionEndExcluding: "2.0",
      }] }] }] },
    }, ingestNvdCve);
    expect(matchAdvisoryToIdentity(wildcardAdvisory, target).disposition).toBe("PRODUCT_MATCH_VERSION_UNKNOWN");
  });

  it("does not treat NVD CPE entries not marked vulnerable as affected", () => {
    const advisory = normalize({
      cve: { id: "CVE-2026-12349", configurations: [{ nodes: [{ cpeMatch: [{
        criteria: "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*", vulnerable: false,
      }] }] }] },
    }, ingestNvdCve);
    const target: SoftwareIdentity = {
      schemaVersion: "1.0.0", name: "widget", vendor: "acme",
      cpe: "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*", version: "1.2.3",
    };
    expect(matchAdvisoryToIdentity(advisory, target).disposition).toBe("PRODUCT_MATCH_VERSION_UNKNOWN");
  });

  it("does not correlate across package ecosystems", () => {
    const advisory = normalize({
      id: "OSV-FIXTURE-4",
      affected: [{ package: { ecosystem: "npm", name: "widget" }, versions: ["1.5.0"] }],
    }, ingestOsvVulnerability);
    expect(matchAdvisoryToIdentity(advisory, packageIdentity({ ecosystem: "pypi", version: "1.5.0" })).disposition)
      .toBe("NO_PRODUCT_MATCH");
  });

  it("compares strict SemVer including prerelease precedence and rejects loose versions", () => {
    expect(compareSemVer("1.0.0-alpha.1", "1.0.0-alpha.2")).toBe(-1);
    expect(compareSemVer("1.0.0-rc.1", "1.0.0")).toBe(-1);
    expect(compareSemVer("1.0.0+build.1", "1.0.0+build.2")).toBe(0);
    expect(compareSemVer("v1.0.0", "1.0.0")).toBeNull();
    expect(compareSemVer("1.0", "1.0.0")).toBeNull();
  });
});
