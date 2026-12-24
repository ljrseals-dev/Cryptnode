import { createHash } from "node:crypto";
import type { RetrievalMethod } from "../evidence/provenance.js";

export const ADVISORY_SCHEMA_VERSION = "1.2.0" as const;
export const ADVISORY_PARSER_VERSION = "cn05-advisory-parser/1.0.4" as const;
export const MAX_ADVISORY_RECORD_BYTES = 10 * 1024 * 1024;
export const MAX_NVD_CONFIGURATION_DEPTH = 64;
export const MAX_NVD_CONFIGURATION_NODES = 10_000;

export type AdvisorySource = "nvd" | "osv" | "cisa-kev" | "cve-record" | "vendor";
export type SourceConfidence = "authoritative-source" | "vendor-source" | "community-curated" | "unknown";
export type IngestionStatus = "ingested" | "partial" | "rejected";

export interface AdvisoryVersionRange {
  product: string;
  ecosystem?: string;
  packageName?: string;
  packagePurl?: string;
  cpeCriteria?: string;
  version?: string;
  versionType?: string;
  rangeType?: string;
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
  limit?: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
  status?: string;
}

export interface AdvisoryClaim {
  kind: "severity" | "cvss-vector" | "affected-version" | "fixed-version" | "exploit-status" | "exploited-vulnerability" | "ransomware-campaign-use" | "remediation";
  value: string;
  sourcePath: string;
}

export interface NormalizedAdvisory {
  schemaVersion: typeof ADVISORY_SCHEMA_VERSION;
  source: AdvisorySource;
  sourceIdentifier: string;
  advisoryId: string;
  canonicalUrl: string;
  publisher: string;
  publishedAt?: string;
  modifiedAt?: string;
  sourceAddedAt?: string;
  dueDate?: string;
  retrievedAt: string;
  retrievalMethod: RetrievalMethod;
  sourceDocumentPath?: string;
  responseContentType?: string;
  responseEtag?: string;
  responseLastModified?: string;
  products: readonly string[];
  versionRanges: readonly AdvisoryVersionRange[];
  claims: readonly AdvisoryClaim[];
  sourceConfidence: SourceConfidence;
  rawRecordSha256: string;
  parserVersion: typeof ADVISORY_PARSER_VERSION;
  licenseTermsNote: string;
  ingestionStatus: IngestionStatus;
  limitations: readonly string[];
}

export interface AdvisoryIngestionResult {
  advisory: NormalizedAdvisory;
  /** Exact original bytes; callers must persist these before treating ingestion as durable. */
  rawRecordBytes: Uint8Array;
}

export interface AdvisoryIngestionContext {
  /** Exact canonical source URL supplied by the collector; no URL is synthesized. */
  canonicalUrl: string;
  retrievedAt: string;
  retrievalMethod?: RetrievalMethod;
  sourceDocumentPath?: string;
  responseContentType?: string;
  responseEtag?: string;
  responseLastModified?: string;
  licenseTermsNote: string;
}

type JsonObject = Record<string, unknown>;

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function object(value: unknown, path: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${path} must be an object`);
  }
  return value as JsonObject;
}

function string(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function array(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function iso(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  const candidate = string(value);
  if (!candidate || !Number.isFinite(Date.parse(candidate))) {
    throw new Error("source timestamp must be an ISO-compatible string");
  }
  return candidate;
}

function requireIso(value: string, field: string): void {
  if (!Number.isFinite(Date.parse(value))) throw new Error(`${field} must be an ISO-compatible timestamp`);
}

function validateContext(context: AdvisoryIngestionContext): void {
  let url: URL;
  try {
    url = new URL(context.canonicalUrl);
  } catch {
    throw new Error("canonicalUrl must be an absolute HTTPS URL");
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("canonicalUrl must be HTTPS and must not contain credentials");
  }
  requireIso(context.retrievedAt, "retrievedAt");
  if (context.sourceDocumentPath !== undefined && !/^(?:\$|[A-Za-z][A-Za-z0-9_]*(?:\[\d+\])?(?:\.[A-Za-z][A-Za-z0-9_]*(?:\[\d+\])?)*)$/.test(context.sourceDocumentPath)) {
    throw new Error("sourceDocumentPath is invalid");
  }
  for (const field of ["responseContentType", "responseEtag", "responseLastModified"] as const) {
    if (context[field] !== undefined && !context[field]!.trim()) throw new Error(`${field} must be non-empty when supplied`);
  }
  if (context.retrievalMethod !== undefined && !["api", "bulk-download", "manual", "vendor-advisory", "public-disclosure", "unknown"].includes(context.retrievalMethod)) {
    throw new Error("retrievalMethod is invalid");
  }
  if (!context.licenseTermsNote.trim()) throw new Error("licenseTermsNote is required; use an explicit unknown note when unresolved");
}

function resolveSourceDocumentPath(document: unknown, path: string): unknown {
  if (path === "$") return document;
  let current: unknown = document;
  for (const segment of path.split(".")) {
    const match = /^([A-Za-z][A-Za-z0-9_]*)(?:\[(\d+)\])?$/.exec(segment);
    if (!match || !isJsonObject(current) || !Object.prototype.hasOwnProperty.call(current, match[1]!)) {
      throw new Error("sourceDocumentPath does not resolve within rawRecordBytes");
    }
    current = current[match[1]!];
    if (match[2] !== undefined) {
      const index = Number(match[2]);
      if (!Array.isArray(current) || !Number.isSafeInteger(index) || index >= current.length) {
        throw new Error("sourceDocumentPath array index is invalid");
      }
      current = current[index];
    }
  }
  return current;
}

function build(
  source: AdvisorySource,
  sourceIdentifier: string,
  advisoryId: string,
  publisher: string,
  confidence: SourceConfidence,
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
  details: {
    publishedAt?: string;
    modifiedAt?: string;
    sourceAddedAt?: string;
    dueDate?: string;
    products?: string[];
    versionRanges?: AdvisoryVersionRange[];
    claims?: AdvisoryClaim[];
    limitations?: string[];
  },
): AdvisoryIngestionResult {
  validateContext(context);
  if (!sourceIdentifier || !advisoryId || !publisher) throw new Error("source identifier, advisory ID, and publisher are required");
  if (!(rawRecordBytes instanceof Uint8Array) || rawRecordBytes.byteLength === 0) {
    throw new Error("rawRecordBytes must contain the exact non-empty source response bytes");
  }
  if (rawRecordBytes.byteLength > MAX_ADVISORY_RECORD_BYTES) {
    throw new Error(`rawRecordBytes exceeds the ${MAX_ADVISORY_RECORD_BYTES}-byte ingestion limit`);
  }
  // Ensure the bytes and parsed object are not accidentally unrelated.
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawRecordBytes));
  } catch {
    throw new Error("rawRecordBytes must contain valid UTF-8 JSON");
  }
  const selectedRecord = context.sourceDocumentPath
    ? resolveSourceDocumentPath(parsed, context.sourceDocumentPath)
    : parsed;
  if (JSON.stringify(selectedRecord) !== JSON.stringify(rawRecord)) {
    throw new Error("rawRecord must be the parsed value selected from rawRecordBytes at sourceDocumentPath");
  }
  const publishedAt = details.publishedAt;
  const modifiedAt = details.modifiedAt;
  const sourceAddedAt = details.sourceAddedAt;
  const dueDate = details.dueDate;
  if (sourceAddedAt) requireIso(sourceAddedAt, "sourceAddedAt");
  if (dueDate) requireIso(dueDate, "dueDate");
  if (publishedAt) requireIso(publishedAt, "publishedAt");
  if (modifiedAt) requireIso(modifiedAt, "modifiedAt");
  const versionRanges = details.versionRanges ?? [];
  const products = [...new Set([...(details.products ?? []), ...versionRanges.map((range) => range.product)].filter(Boolean))];
  const limitations = [...(details.limitations ?? [])];
  const retrievalMethod = context.retrievalMethod ?? "unknown";
  if (retrievalMethod === "unknown") limitations.push("Retrieval method was not supplied by the collector.");
  const status: IngestionStatus = products.length === 0 && versionRanges.length === 0
    ? "partial"
    : "ingested";
  if (status === "partial") limitations.push("No affected product or version range was supplied by the source record.");
  const advisory: NormalizedAdvisory = {
    schemaVersion: ADVISORY_SCHEMA_VERSION,
    source,
    sourceIdentifier,
    advisoryId,
    canonicalUrl: context.canonicalUrl,
    publisher,
    retrievedAt: context.retrievedAt,
    retrievalMethod,
    ...(context.sourceDocumentPath ? { sourceDocumentPath: context.sourceDocumentPath } : {}),
    ...(context.responseContentType ? { responseContentType: context.responseContentType } : {}),
    ...(context.responseEtag ? { responseEtag: context.responseEtag } : {}),
    ...(context.responseLastModified ? { responseLastModified: context.responseLastModified } : {}),
    products,
    versionRanges,
    claims: details.claims ?? [],
    sourceConfidence: confidence,
    rawRecordSha256: createHash("sha256").update(rawRecordBytes).digest("hex"),
    parserVersion: ADVISORY_PARSER_VERSION,
    licenseTermsNote: context.licenseTermsNote,
    ingestionStatus: status,
    limitations,
    ...(publishedAt ? { publishedAt } : {}),
    ...(modifiedAt ? { modifiedAt } : {}),
    ...(sourceAddedAt ? { sourceAddedAt } : {}),
    ...(dueDate ? { dueDate } : {}),
  };
  return { advisory, rawRecordBytes: new Uint8Array(rawRecordBytes) };
}

/** NVD CVE API 2.0 single-entry adapter. It preserves CPE version-bound fields verbatim. */
export function ingestNvdCve(
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
): AdvisoryIngestionResult {
  const root = object(rawRecord, "NVD record");
  const cve = object(root.cve, "cve");
  const id = string(cve.id);
  if (!id || !/^CVE-\d{4}-\d{4,}$/i.test(id)) throw new Error("NVD record has no valid CVE ID");
  const descriptions = array(cve.descriptions);
  const products: string[] = [];
  const ranges: AdvisoryVersionRange[] = [];
  const pending: Array<{ nodes: unknown[]; depth: number }> = [
    { nodes: array(cve.configurations), depth: 0 },
  ];
  let visitedNodes = 0;
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (current.depth > MAX_NVD_CONFIGURATION_DEPTH) {
      throw new Error(`NVD configuration depth exceeds ${MAX_NVD_CONFIGURATION_DEPTH}`);
    }
    for (const rawNode of current.nodes) {
      visitedNodes += 1;
      if (visitedNodes > MAX_NVD_CONFIGURATION_NODES) {
        throw new Error(`NVD configuration node count exceeds ${MAX_NVD_CONFIGURATION_NODES}`);
      }
      const node = object(rawNode, "configuration node");
      for (const rawMatch of array(node.cpeMatch)) {
        const match = object(rawMatch, "cpeMatch");
        const criteria = string(match.criteria);
        if (!criteria) continue;
        const parts = criteria.split(":");
        const product = parts.length >= 5 ? `${parts[3]}:${parts[4]}` : criteria;
        products.push(product);
        ranges.push({
          product,
          cpeCriteria: criteria,
          ...(string(match.versionStartIncluding) ? { versionStartIncluding: string(match.versionStartIncluding)! } : {}),
          ...(string(match.versionStartExcluding) ? { versionStartExcluding: string(match.versionStartExcluding)! } : {}),
          ...(string(match.versionEndIncluding) ? { versionEndIncluding: string(match.versionEndIncluding)! } : {}),
          ...(string(match.versionEndExcluding) ? { versionEndExcluding: string(match.versionEndExcluding)! } : {}),
          ...(typeof match.vulnerable === "boolean" ? { status: match.vulnerable ? "vulnerable" : "not-marked-vulnerable" } : {}),
        });
      }
      const children = array(node.nodes);
      if (children.length > 0) pending.push({ nodes: children, depth: current.depth + 1 });
    }
  }
  const metrics = object(cve.metrics ?? {}, "metrics");
  const claims: AdvisoryClaim[] = [];
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    for (const rawMetric of array(metrics[key])) {
      const metric = object(rawMetric, key);
      const data = object(metric.cvssData ?? {}, `${key}.cvssData`);
      const score = typeof data.baseScore === "number" ? String(data.baseScore) : undefined;
      const severity = string(data.baseSeverity);
      const vector = string(data.vectorString);
      if (score || severity) claims.push({ kind: "severity", value: [severity, score].filter(Boolean).join(" "), sourcePath: `cve.metrics.${key}` });
      if (vector) claims.push({ kind: "cvss-vector", value: vector, sourcePath: `cve.metrics.${key}.cvssData.vectorString` });
    }
  }
  return build("nvd", "nvd-cve-api-2.0", id, "National Vulnerability Database (NIST)", "authoritative-source",
    rawRecord, rawRecordBytes, context, {
      ...(iso(cve.published) ? { publishedAt: iso(cve.published)! } : {}),
      ...(iso(cve.lastModified) ? { modifiedAt: iso(cve.lastModified)! } : {}),
      products, versionRanges: ranges, claims,
      limitations: descriptions.length === 0 ? ["NVD description was absent from this record."] : [],
    });
}

/** OSV schema adapter; event boundaries are grouped but original range type and markers remain explicit. */
export function ingestOsvVulnerability(
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
): AdvisoryIngestionResult {
  const record = object(rawRecord, "OSV record");
  const id = string(record.id);
  if (!id) throw new Error("OSV record ID is required");
  const products: string[] = [];
  const ranges: AdvisoryVersionRange[] = [];
  for (const rawAffected of array(record.affected)) {
    const affected = object(rawAffected, "affected");
    const pkg = object(affected.package, "affected.package");
    const name = string(pkg.name);
    const ecosystem = string(pkg.ecosystem);
    const packagePurl = string(pkg.purl);
    if (!name) continue;
    const product = packagePurl ?? (ecosystem ? `${ecosystem}:${name}` : name);
    products.push(product);
    for (const rawVersion of array(affected.versions)) {
      const exactVersion = string(rawVersion);
      if (exactVersion) {
        ranges.push({
          product,
          packageName: name,
          ...(ecosystem ? { ecosystem } : {}),
          ...(packagePurl ? { packagePurl } : {}),
          version: exactVersion,
          status: "source-listed-affected-version",
        });
      }
    }
    for (const rawRange of array(affected.ranges)) {
      const range = object(rawRange, "affected range");
      const rangeType = string(range.type);
      let openIntroduced: string | undefined;
      const base = {
        product,
        packageName: name,
        ...(ecosystem ? { ecosystem } : {}),
        ...(packagePurl ? { packagePurl } : {}),
        ...(rangeType ? { versionType: rangeType, rangeType } : {}),
      };
      for (const rawEvent of array(range.events)) {
        const event = object(rawEvent, "range event");
        const introduced = string(event.introduced);
        const fixed = string(event.fixed);
        const lastAffected = string(event.last_affected);
        const limit = string(event.limit);
        if (introduced) {
          if (openIntroduced !== undefined) ranges.push({ ...base, introduced: openIntroduced });
          openIntroduced = introduced;
        }
        if (fixed || lastAffected || limit) {
          ranges.push({
            ...base,
            introduced: openIntroduced ?? "0",
            ...(fixed ? { fixed } : {}),
            ...(lastAffected ? { lastAffected } : {}),
            ...(limit ? { limit } : {}),
          });
          openIntroduced = undefined;
        }
      }
      if (openIntroduced !== undefined) ranges.push({ ...base, introduced: openIntroduced });
    }
  }
  const claims: AdvisoryClaim[] = [];
  for (const rawSeverity of array(record.severity)) {
    const severity = object(rawSeverity, "severity");
    const score = string(severity.score);
    const type = string(severity.type);
    if (score) claims.push({ kind: "cvss-vector", value: score, sourcePath: `severity[${type ?? "unknown"}]` });
  }
  return build("osv", "osv-api-v1", id, "OSV", "community-curated", rawRecord, rawRecordBytes, context, {
    ...(iso(record.published) ? { publishedAt: iso(record.published)! } : {}),
    ...(iso(record.modified) ? { modifiedAt: iso(record.modified)! } : {}),
    products, versionRanges: ranges, claims,
    limitations: products.length === 0 ? ["OSV record contains no affected package identity."] : [],
  });
}

/** CISA KEV catalog-entry adapter. KEV membership is not converted into a version range. */
export function ingestCisaKevEntry(
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
): AdvisoryIngestionResult {
  const record = object(rawRecord, "CISA KEV entry");
  const id = string(record.cveID);
  if (!id || !/^CVE-\d{4}-\d{4,}$/i.test(id)) throw new Error("CISA KEV entry requires a valid cveID");
  const product = [string(record.vendorProject), string(record.product)].filter(Boolean).join(":");
  const claims: AdvisoryClaim[] = [
    { kind: "exploited-vulnerability", value: "listed-in-cisa-kev-catalog", sourcePath: "cveID" },
  ];
  if (string(record.knownRansomwareCampaignUse)) {
    claims.push({ kind: "ransomware-campaign-use", value: string(record.knownRansomwareCampaignUse)!, sourcePath: "knownRansomwareCampaignUse" });
  }
  if (string(record.requiredAction)) {
    claims.push({ kind: "remediation", value: string(record.requiredAction)!, sourcePath: "requiredAction" });
  }
  const dateAdded = iso(record.dateAdded);
  const dueDate = iso(record.dueDate);
  const limitations = dueDate ? [] : ["CISA KEV due date was absent or not a valid timestamp."];
  return build("cisa-kev", "cisa-kev-catalog", id, "Cybersecurity and Infrastructure Security Agency", "authoritative-source",
    rawRecord, rawRecordBytes, context, {
      ...(dateAdded ? { sourceAddedAt: dateAdded } : {}),
      ...(dueDate ? { dueDate } : {}),
      products: product ? [product] : [],
      claims,
      limitations,
    });
}

/** CVE Program JSON 5.x container adapter. Vendor CNA claims remain attributed to the CNA. */
export function ingestCveRecord(
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
): AdvisoryIngestionResult {
  const root = object(rawRecord, "CVE record");
  const metadata = object(root.cveMetadata, "cveMetadata");
  const id = string(metadata.cveId);
  if (!id || !/^CVE-\d{4}-\d{4,}$/i.test(id)) throw new Error("CVE record requires a valid cveMetadata.cveId");
  const containers = object(root.containers, "containers");
  const cna = object(containers.cna, "containers.cna");
  const products: string[] = [];
  const ranges: AdvisoryVersionRange[] = [];
  for (const rawAffected of array(cna.affected)) {
    const affected = object(rawAffected, "CNA affected item");
    const vendor = string(affected.vendor);
    const product = string(affected.product);
    const label = [vendor, product].filter(Boolean).join(":");
    if (!label) continue;
    products.push(label);
    for (const rawVersion of array(affected.versions)) {
      const version = object(rawVersion, "CNA affected version");
      const versionValue = string(version.version);
      if (!versionValue) continue;
      const lessThan = string(version.lessThan);
      const lessThanOrEqual = string(version.lessThanOrEqual);
      const versionType = string(version.versionType);
      ranges.push({
        product: label,
        version: versionValue,
        ...(lessThan || lessThanOrEqual ? { introduced: versionValue } : {}),
        ...(lessThan ? { versionEndExcluding: lessThan } : {}),
        ...(lessThanOrEqual ? { versionEndIncluding: lessThanOrEqual } : {}),
        ...(versionType ? { versionType } : {}),
        ...(string(version.status) ? { status: string(version.status)! } : {}),
      });
    }
  }
  const descriptions = array(cna.descriptions);
  const claims: AdvisoryClaim[] = [];
  for (const rawMetric of array(cna.metrics)) {
    const metric = object(rawMetric, "CNA metric");
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      if (metric[key] === undefined) continue;
      const cvss = object(metric[key], `CNA CVSS metric ${key}`);
      const vector = string(cvss.vectorString);
      const severity = string(cvss.baseSeverity);
      const score = typeof cvss.baseScore === "number" ? String(cvss.baseScore) : undefined;
      if (vector) claims.push({ kind: "cvss-vector", value: vector, sourcePath: `containers.cna.metrics.${key}.vectorString` });
      if (severity || score) claims.push({ kind: "severity", value: [severity, score].filter(Boolean).join(" "), sourcePath: `containers.cna.metrics.${key}` });
    }
  }
  const cnaOrg = string(cna.providerMetadata && object(cna.providerMetadata, "providerMetadata").shortName) ?? "CVE Program CNA";
  return build("cve-record", "cve-program-json-5", id, cnaOrg, "authoritative-source", rawRecord, rawRecordBytes, context, {
    ...(iso(metadata.datePublished) ? { publishedAt: iso(metadata.datePublished)! } : {}),
    ...(iso(metadata.dateUpdated) ? { modifiedAt: iso(metadata.dateUpdated)! } : {}),
    products, versionRanges: ranges, claims,
    limitations: descriptions.length === 0 ? ["CNA description was absent from this record."] : [],
  });
}

/** Vendor advisory adapter for an explicitly mapped, documented vendor JSON shape. */
export function ingestVendorAdvisory(
  rawRecord: unknown,
  rawRecordBytes: Uint8Array,
  context: AdvisoryIngestionContext,
): AdvisoryIngestionResult {
  const record = object(rawRecord, "vendor advisory");
  const id = string(record.advisoryId);
  const vendor = string(record.vendor);
  if (!id || !vendor) throw new Error("Vendor advisory requires advisoryId and vendor");
  const products: string[] = [];
  const ranges: AdvisoryVersionRange[] = [];
  for (const rawProduct of array(record.affectedProducts)) {
    const affected = object(rawProduct, "affectedProducts item");
    const name = string(affected.product);
    if (!name) continue;
    const productLabel = `${vendor}:${name}`;
    products.push(productLabel);
    for (const rawRange of array(affected.versionRanges)) {
      const range = object(rawRange, "vendor version range");
      ranges.push({
        product: productLabel,
        ...(string(range.introduced) ? { introduced: string(range.introduced)! } : {}),
        ...(string(range.fixed) ? { fixed: string(range.fixed)! } : {}),
        ...(string(range.lessThan) ? { versionEndExcluding: string(range.lessThan)! } : {}),
        ...(string(range.lessThanOrEqual) ? { versionEndIncluding: string(range.lessThanOrEqual)! } : {}),
        ...(string(range.versionType) ? { versionType: string(range.versionType)! } : {}),
        ...(string(range.status) ? { status: string(range.status)! } : {}),
      });
    }
  }
  const claims: AdvisoryClaim[] = [];
  if (string(record.severity)) claims.push({ kind: "severity", value: string(record.severity)!, sourcePath: "severity" });
  if (string(record.remediation)) claims.push({ kind: "remediation", value: string(record.remediation)!, sourcePath: "remediation" });
  return build("vendor", `vendor:${vendor.toLowerCase()}`, id, vendor, "vendor-source", rawRecord, rawRecordBytes, context, {
    ...(iso(record.publishedAt) ? { publishedAt: iso(record.publishedAt)! } : {}),
    ...(iso(record.modifiedAt) ? { modifiedAt: iso(record.modifiedAt)! } : {}),
    products, versionRanges: ranges, claims,
  });
}
