import {
  ingestCisaKevEntry,
  ingestNvdCve,
  ingestOsvVulnerability,
  type AdvisoryIngestionContext,
  type AdvisoryIngestionResult,
} from "./advisories.js";
import { sha256Hex } from "../evidence/provenance.js";

const OSV_BASE = "https://api.osv.dev/v1/vulns/";
const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_KEV_ENTRIES = 10_000;

export interface AdvisorySourceClientOptions {
  fetcher?: typeof fetch;
  now?: () => Date;
  timeoutMs?: number;
  maxResponseBytes?: number;
  nvdApiKey?: string;
}

export interface CisaKevCatalogEntry {
  cveId: string;
  sourceDocumentPath: string;
  record: Record<string, unknown>;
}

export interface CisaKevCatalogSnapshot {
  canonicalUrl: string;
  retrievedAt: string;
  responseContentType: string;
  responseEtag?: string;
  responseLastModified?: string;
  catalogVersion?: string;
  dateReleased?: string;
  count: number;
  rawRecordBytes: Uint8Array;
  rawRecordSha256: string;
  entries: readonly CisaKevCatalogEntry[];
}

interface JsonResponse {
  url: string;
  bytes: Uint8Array;
  json: Record<string, unknown>;
  contentType: string;
  etag?: string;
  lastModified?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== "string" || !value.trim()) throw new Error(`ADVISORY_SOURCE_FIELD_INVALID: ${field}`);
  return value;
}

function parseJson(bytes: Uint8Array): Record<string, unknown> {
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("ADVISORY_RESPONSE_UTF8_INVALID");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    throw new Error("ADVISORY_RESPONSE_JSON_INVALID");
  }
  if (!isRecord(parsed)) throw new Error("ADVISORY_RESPONSE_ROOT_NOT_OBJECT");
  return parsed;
}

async function readLimitedBody(response: Response, maxBytes: number): Promise<Uint8Array> {
  const declaredLength = response.headers.get("content-length");
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new Error("ADVISORY_RESPONSE_TOO_LARGE");
    }
  }
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maxBytes) throw new Error("ADVISORY_RESPONSE_TOO_LARGE");
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error("ADVISORY_RESPONSE_TOO_LARGE");
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/**
 * Bounded, allowlisted public advisory acquisition. This client never accepts
 * caller-supplied URLs, follows no redirects, omits ambient credentials, and
 * returns source bytes for explicit persistence by the caller.
 */
export class AdvisorySourceClient {
  private readonly fetcher: typeof fetch;
  private readonly now: () => Date;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly nvdApiKey: string | undefined;

  constructor(options: AdvisorySourceClientOptions = {}) {
    this.fetcher = options.fetcher ?? fetch;
    this.now = options.now ?? (() => new Date());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.nvdApiKey = options.nvdApiKey?.trim() || undefined;
    if (!Number.isSafeInteger(this.timeoutMs) || this.timeoutMs < 1) {
      throw new Error("ADVISORY_TIMEOUT_INVALID");
    }
    if (!Number.isSafeInteger(this.maxResponseBytes) || this.maxResponseBytes < 1) {
      throw new Error("ADVISORY_MAX_RESPONSE_BYTES_INVALID");
    }
  }

  private async getJson(url: string, headers: Record<string, string> = {}): Promise<JsonResponse> {
    const expectedOrigin = new URL(url).origin;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetcher(url, {
        method: "GET",
        headers: { accept: "application/json", "user-agent": "Cryptnode-Advisory-Client/1.0", ...headers },
        redirect: "error",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: controller.signal,
      });
      if (response.redirected || (response.status >= 300 && response.status < 400)) {
        throw new Error("ADVISORY_REDIRECT_REJECTED");
      }
      if (!response.ok) throw new Error(`ADVISORY_HTTP_STATUS_${response.status}`);
      if (response.url && new URL(response.url).origin !== expectedOrigin) {
        throw new Error("ADVISORY_RESPONSE_ORIGIN_MISMATCH");
      }
      const contentTypeHeader = response.headers.get("content-type") ?? "";
      const contentType = contentTypeHeader.split(";")[0]!.trim().toLowerCase();
      if (contentType !== "application/json" && !contentType.endsWith("+json")) {
        throw new Error("ADVISORY_CONTENT_TYPE_REJECTED");
      }
      const bytes = await readLimitedBody(response, this.maxResponseBytes);
      return {
        url,
        bytes,
        json: parseJson(bytes),
        contentType,
        ...(response.headers.get("etag") ? { etag: response.headers.get("etag")! } : {}),
        ...(response.headers.get("last-modified") ? { lastModified: response.headers.get("last-modified")! } : {}),
      };
    } catch (error) {
      if (controller.signal.aborted) throw new Error("ADVISORY_FETCH_TIMEOUT");
      if (error instanceof Error && error.message.startsWith("ADVISORY_")) throw error;
      throw new Error("ADVISORY_FETCH_FAILED", { cause: error });
    } finally {
      clearTimeout(timeout);
    }
  }

  private context(
    response: JsonResponse,
    retrievalMethod: Exclude<AdvisoryIngestionContext["retrievalMethod"], undefined>,
    sourceDocumentPath: string,
    licenseTermsNote: string,
  ): AdvisoryIngestionContext {
    return {
      canonicalUrl: response.url,
      retrievedAt: this.now().toISOString(),
      retrievalMethod,
      sourceDocumentPath,
      responseContentType: response.contentType,
      ...(response.etag ? { responseEtag: response.etag } : {}),
      ...(response.lastModified ? { responseLastModified: response.lastModified } : {}),
      licenseTermsNote,
    };
  }

  async fetchOsvVulnerability(id: string): Promise<AdvisoryIngestionResult> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) throw new Error("ADVISORY_OSV_ID_INVALID");
    const response = await this.getJson(`${OSV_BASE}${encodeURIComponent(id)}`);
    const context = this.context(
      response, "api", "$",
      "OSV source licensing/redistribution terms were not independently reviewed; license status remains unknown.",
    );
    return ingestOsvVulnerability(response.json, response.bytes, context);
  }

  async fetchNvdCve(cveId: string): Promise<AdvisoryIngestionResult> {
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) throw new Error("ADVISORY_CVE_ID_INVALID");
    const url = new URL(NVD_BASE);
    url.searchParams.set("cveId", cveId);
    const response = await this.getJson(url.toString(), this.nvdApiKey ? { apiKey: this.nvdApiKey } : {});
    const vulnerabilities = response.json.vulnerabilities;
    if (!Array.isArray(vulnerabilities)) throw new Error("ADVISORY_NVD_RESPONSE_INVALID");
    const matches = vulnerabilities.map((item, index) => ({ item, index }))
      .filter(({ item }) => isRecord(item) && isRecord(item.cve) && item.cve.id === cveId);
    if (matches.length === 0) throw new Error("ADVISORY_NVD_CVE_NOT_FOUND");
    if (matches.length !== 1) throw new Error("ADVISORY_NVD_CVE_AMBIGUOUS");
    const { item, index } = matches[0]!;
    const context = this.context(
      response, "api", `vulnerabilities[${index}]`,
      "NVD source terms and downstream redistribution conditions were not independently reviewed; license status remains unknown.",
    );
    return ingestNvdCve(item, response.bytes, context);
  }

  async fetchCisaKevCatalog(): Promise<CisaKevCatalogSnapshot> {
    const response = await this.getJson(CISA_KEV_URL);
    const rawEntries = response.json.vulnerabilities;
    if (!Array.isArray(rawEntries)) throw new Error("ADVISORY_CISA_KEV_RESPONSE_INVALID");
    if (rawEntries.length > MAX_KEV_ENTRIES) throw new Error("ADVISORY_CISA_KEV_ENTRY_LIMIT");
    if (response.json.count !== undefined && (typeof response.json.count !== "number" || response.json.count !== rawEntries.length)) {
      throw new Error("ADVISORY_CISA_KEV_COUNT_MISMATCH");
    }
    const seen = new Set<string>();
    const entries = rawEntries.map((rawEntry, index) => {
      if (!isRecord(rawEntry)) throw new Error(`ADVISORY_CISA_KEV_ENTRY_INVALID: ${index}`);
      const cveId = requiredString(rawEntry.cveID, `vulnerabilities[${index}].cveID`);
      if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) throw new Error("ADVISORY_CISA_KEV_CVE_ID_INVALID");
      if (seen.has(cveId)) throw new Error("ADVISORY_CISA_KEV_DUPLICATE_CVE");
      seen.add(cveId);
      return { cveId, sourceDocumentPath: `vulnerabilities[${index}]`, record: rawEntry };
    });
    return {
      canonicalUrl: response.url,
      retrievedAt: this.now().toISOString(),
      responseContentType: response.contentType,
      ...(response.etag ? { responseEtag: response.etag } : {}),
      ...(response.lastModified ? { responseLastModified: response.lastModified } : {}),
      ...(typeof response.json.catalogVersion === "string" ? { catalogVersion: response.json.catalogVersion } : {}),
      ...(typeof response.json.dateReleased === "string" ? { dateReleased: response.json.dateReleased } : {}),
      count: entries.length,
      rawRecordBytes: response.bytes,
      rawRecordSha256: sha256Hex(response.bytes),
      entries,
    };
  }

  normalizeCisaKevEntry(snapshot: CisaKevCatalogSnapshot, cveId: string): AdvisoryIngestionResult {
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) throw new Error("ADVISORY_CVE_ID_INVALID");
    if (snapshot.canonicalUrl !== CISA_KEV_URL || snapshot.responseContentType !== "application/json" ||
        snapshot.count !== snapshot.entries.length || !Number.isFinite(Date.parse(snapshot.retrievedAt))) {
      throw new Error("ADVISORY_CISA_KEV_SNAPSHOT_METADATA_INVALID");
    }
    if (sha256Hex(snapshot.rawRecordBytes) !== snapshot.rawRecordSha256) throw new Error("ADVISORY_CISA_KEV_SNAPSHOT_HASH_MISMATCH");
    const entry = snapshot.entries.find(candidate => candidate.cveId === cveId);
    if (!entry) throw new Error("ADVISORY_CISA_KEV_CVE_NOT_FOUND");
    const pathMatch = /^vulnerabilities\[(\d+)\]$/.exec(entry.sourceDocumentPath);
    if (!pathMatch) throw new Error("ADVISORY_CISA_KEV_SOURCE_PATH_INVALID");
    const feed = parseJson(snapshot.rawRecordBytes);
    const feedEntries = feed.vulnerabilities;
    const sourceEntry = Array.isArray(feedEntries) ? feedEntries[Number(pathMatch[1])] : undefined;
    if (!isRecord(sourceEntry) || sourceEntry.cveID !== cveId || JSON.stringify(sourceEntry) !== JSON.stringify(entry.record)) {
      throw new Error("ADVISORY_CISA_KEV_SNAPSHOT_ENTRY_MISMATCH");
    }
    const context: AdvisoryIngestionContext = {
      canonicalUrl: snapshot.canonicalUrl,
      retrievedAt: snapshot.retrievedAt,
      retrievalMethod: "bulk-download",
      sourceDocumentPath: entry.sourceDocumentPath,
      responseContentType: snapshot.responseContentType,
      ...(snapshot.responseEtag ? { responseEtag: snapshot.responseEtag } : {}),
      ...(snapshot.responseLastModified ? { responseLastModified: snapshot.responseLastModified } : {}),
      licenseTermsNote: "CISA KEV feed redistribution/license terms were not independently reviewed; license status remains unknown.",
    };
    return ingestCisaKevEntry(entry.record, snapshot.rawRecordBytes, context);
  }

  async fetchCisaKevEntry(cveId: string): Promise<AdvisoryIngestionResult> {
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) throw new Error("ADVISORY_CVE_ID_INVALID");
    const snapshot = await this.fetchCisaKevCatalog();
    return this.normalizeCisaKevEntry(snapshot, cveId);
  }
}
