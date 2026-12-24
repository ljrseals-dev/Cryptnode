import { describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EvidenceStore } from "../../src/evidence/store.js";
import { correlatePersistedAdvisory, persistAdvisoryIngestion } from "../../src/intelligence/advisory-persistence.js";
import { AdvisorySourceClient } from "../../src/intelligence/source-client.js";

const fixedNow = () => new Date("2026-12-24T12:00:00.000Z");

function response(body: unknown, headers: Record<string, string> = {}, status = 200): Response {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function kevEntry(cveID: string) {
  return {
    cveID, vendorProject: "Acme", product: "Widget",
    vulnerabilityName: "Acme Widget vulnerability",
    dateAdded: "2026-12-20",
    shortDescription: "Synthetic defensive test fixture.",
    requiredAction: "Apply vendor updates.",
    dueDate: "2027-01-20",
    knownRansomwareCampaignUse: "Unknown",
  };
}

describe("bounded advisory source acquisition", () => {
  it("fetches one OSV record from the fixed API host and retains response provenance", async () => {
    const record = {
      id: "OSV-FETCH-1",
      affected: [{ package: { ecosystem: "npm", name: "widget" }, versions: ["1.0.0"] }],
    };
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const client = new AdvisorySourceClient({
      now: fixedNow,
      fetcher: async (input, init) => {
        calls.push({ url: String(input), init });
        return response(record, { etag: '"osv-etag"', "last-modified": "Wed, 24 Dec 2026 12:00:00 GMT" });
      },
    });
    const result = await client.fetchOsvVulnerability("OSV-FETCH-1");
    expect(calls[0]?.url).toBe("https://api.osv.dev/v1/vulns/OSV-FETCH-1");
    expect(calls[0]?.init).toMatchObject({
      method: "GET", redirect: "error", credentials: "omit",
      referrerPolicy: "no-referrer", cache: "no-store",
    });
    expect(result.advisory).toMatchObject({
      source: "osv", retrievalMethod: "api", sourceDocumentPath: "$",
      responseContentType: "application/json", responseEtag: '"osv-etag"',
      retrievedAt: "2026-12-24T12:00:00.000Z",
    });
    expect(new TextDecoder().decode(result.rawRecordBytes)).toBe(JSON.stringify(record));
  });

  it("queries one NVD CVE and keeps the API key in a header, not the URL", async () => {
    const cveId = "CVE-2026-44444";
    const envelope = { vulnerabilities: [{ cve: { id: cveId, descriptions: [], configurations: [] } }] };
    let calledUrl = "";
    let calledHeaders: HeadersInit | undefined;
    const client = new AdvisorySourceClient({
      now: fixedNow,
      nvdApiKey: "test-only-key",
      fetcher: async (input, init) => {
        calledUrl = String(input);
        calledHeaders = init?.headers;
        return response(envelope, { etag: '"nvd-etag"' });
      },
    });
    const result = await client.fetchNvdCve(cveId);
    const url = new URL(calledUrl);
    expect(url.origin).toBe("https://services.nvd.nist.gov");
    expect(url.pathname).toBe("/rest/json/cves/2.0");
    expect(url.searchParams.get("cveId")).toBe(cveId);
    expect(calledUrl).not.toContain("test-only-key");
    expect(new Headers(calledHeaders).get("apiKey")).toBe("test-only-key");
    expect(result.advisory).toMatchObject({
      source: "nvd", retrievalMethod: "api", sourceDocumentPath: "vulnerabilities[0]",
      responseEtag: '"nvd-etag"',
    });
  });

  it("loads one CISA KEV snapshot and normalizes a selected entry with its exact feed path", async () => {
    const feed = {
      catalogVersion: "2026.12.24",
      dateReleased: "2026-12-24T00:00:00.000Z",
      count: 2,
      vulnerabilities: [kevEntry("CVE-2026-55551"), kevEntry("CVE-2026-55552")],
    };
    let calls = 0;
    const client = new AdvisorySourceClient({
      now: fixedNow,
      fetcher: async () => {
        calls += 1;
        return response(feed, { etag: '"kev-etag"' });
      },
    });
    const snapshot = await client.fetchCisaKevCatalog();
    expect(snapshot.count).toBe(2);
    expect(snapshot.rawRecordSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(snapshot.entries[1]?.sourceDocumentPath).toBe("vulnerabilities[1]");
    const result = client.normalizeCisaKevEntry(snapshot, "CVE-2026-55552");
    expect(result.advisory).toMatchObject({
      source: "cisa-kev", retrievalMethod: "bulk-download",
      sourceDocumentPath: "vulnerabilities[1]", responseEtag: '"kev-etag"',
    });
    expect(new TextDecoder().decode(result.rawRecordBytes)).toBe(JSON.stringify(feed));
    expect(calls).toBe(1);
  });

  it("rejects modified catalog bytes or modified entry objects before normalization", async () => {
    const feed = { count: 1, vulnerabilities: [kevEntry("CVE-2026-55553")] };
    const client = new AdvisorySourceClient({ fetcher: async () => response(feed) });
    const snapshot = await client.fetchCisaKevCatalog();
    snapshot.rawRecordBytes[0] = snapshot.rawRecordBytes[0]! ^ 1;
    expect(() => client.normalizeCisaKevEntry(snapshot, "CVE-2026-55553"))
      .toThrow("ADVISORY_CISA_KEV_SNAPSHOT_HASH_MISMATCH");

    const clean = await client.fetchCisaKevCatalog();
    (clean.entries[0]!.record as Record<string, unknown>).product = "Tampered";
    expect(() => client.normalizeCisaKevEntry(clean, "CVE-2026-55553"))
      .toThrow("ADVISORY_CISA_KEV_SNAPSHOT_ENTRY_MISMATCH");
  });

  it("runs a mocked OSV acquisition through durable persistence and persisted correlation", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-source-e2e-"));
    try {
      const record = {
        id: "OSV-E2E-1",
        affected: [{ package: { ecosystem: "npm", name: "widget" }, versions: ["1.0.0"] }],
      };
      const client = new AdvisorySourceClient({
        now: fixedNow,
        fetcher: async () => response(record, { etag: '"e2e-etag"' }),
      });
      const ingestion = await client.fetchOsvVulnerability("OSV-E2E-1");
      const store = await EvidenceStore.open(root);
      const persisted = await persistAdvisoryIngestion(store, ingestion);
      const assessment = await correlatePersistedAdvisory(store, persisted.evidence.id, {
        schemaVersion: "1.0.0", name: "widget", ecosystem: "npm", version: "1.0.0",
      });
      expect(assessment.correlation.disposition).toBe("SOURCE_ASSERTS_AFFECTED");
      expect(assessment.correlation.sourceDocumentPath).toBe("$");
      expect(assessment.correlation.responseEtag).toBe('"e2e-etag"');
      expect(persisted.evidence.advisoryMetadata?.sourceIdentifier).toBe("osv-api-v1");
      expect(await store.verify()).toMatchObject({ evidenceCount: 1, claimCount: 1 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects invalid identifiers before issuing a request", async () => {
    let calls = 0;
    const client = new AdvisorySourceClient({ fetcher: async () => {
      calls += 1;
      return response({});
    } });
    await expect(client.fetchOsvVulnerability("https://attacker.invalid")).rejects.toThrow("ADVISORY_OSV_ID_INVALID");
    await expect(client.fetchNvdCve("not-a-cve")).rejects.toThrow("ADVISORY_CVE_ID_INVALID");
    await expect(client.fetchCisaKevEntry("not-a-cve")).rejects.toThrow("ADVISORY_CVE_ID_INVALID");
    expect(calls).toBe(0);
  });

  it("rejects non-JSON, redirects, and oversized responses", async () => {
    const nonJson = new AdvisorySourceClient({
      fetcher: async () => new Response("nope", { status: 200, headers: { "content-type": "text/plain" } }),
    });
    await expect(nonJson.fetchOsvVulnerability("OSV-1")).rejects.toThrow("ADVISORY_CONTENT_TYPE_REJECTED");

    const redirect = new AdvisorySourceClient({
      fetcher: async () => response({}, {}, 302),
    });
    await expect(redirect.fetchOsvVulnerability("OSV-1")).rejects.toThrow("ADVISORY_REDIRECT_REJECTED");

    const oversized = new AdvisorySourceClient({
      maxResponseBytes: 8,
      fetcher: async () => new Response(JSON.stringify({ too: "large" }), {
        status: 200, headers: { "content-type": "application/json", "content-length": "100" },
      }),
    });
    await expect(oversized.fetchOsvVulnerability("OSV-1")).rejects.toThrow("ADVISORY_RESPONSE_TOO_LARGE");
  });

  it("rejects inconsistent CISA catalog counts", async () => {
    const client = new AdvisorySourceClient({
      fetcher: async () => response({ count: 2, vulnerabilities: [kevEntry("CVE-2026-55554")] }),
    });
    await expect(client.fetchCisaKevCatalog()).rejects.toThrow("ADVISORY_CISA_KEV_COUNT_MISMATCH");
  });

  it("enforces a request timeout", async () => {
    const client = new AdvisorySourceClient({
      timeoutMs: 5,
      fetcher: async (_input, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      }),
    });
    await expect(client.fetchOsvVulnerability("OSV-TIMEOUT")).rejects.toThrow("ADVISORY_FETCH_TIMEOUT");
  });
});
