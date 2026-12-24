import { createHash } from "node:crypto";

export type VerificationState = "unverified" | "source-reported" | "independently-verified" | "disputed" | "insufficient-evidence";
export type RetrievalMethod = "api" | "bulk-download" | "manual" | "vendor-advisory" | "public-disclosure" | "unknown";
export type AdvisorySourceKind = "nvd" | "osv" | "cisa-kev" | "cve-record" | "vendor";
export type AdvisorySourceConfidence = "authoritative-source" | "vendor-source" | "community-curated" | "unknown";
export type AdvisoryIngestionStatus = "ingested" | "partial" | "rejected";

export interface AdvisoryEvidenceMetadata {
  source: AdvisorySourceKind;
  sourceIdentifier: string;
  advisoryId: string;
  sourceConfidence: AdvisorySourceConfidence;
  schemaVersion: string;
  parserVersion: string;
  ingestionStatus: AdvisoryIngestionStatus;
  licenseTermsNote: string;
  sourceDocumentPath?: string;
  responseContentType?: string;
  responseEtag?: string;
  responseLastModified?: string;
}

export interface EvidenceRecord {
  id: string; sourceUrl: string; sourceOrganization: string; acquiredAt: string;
  publishedAt?: string; contentHash: string; documentRevision?: string;
  licenseStatus: "public" | "restricted" | "unknown" | "internal";
  retrievalMethod: RetrievalMethod; verificationState: VerificationState;
  relatedCves: string[]; relatedCwes: string[]; relatedTechnologies: string[];
  confidence: number; limitations: string[]; advisoryMetadata?: AdvisoryEvidenceMetadata; aiModelVersion?: string; aiSeed?: string;
}

const LICENSE_STATUSES = ["public", "restricted", "unknown", "internal"] as const;
const RETRIEVAL_METHODS = ["api", "bulk-download", "manual", "vendor-advisory", "public-disclosure", "unknown"] as const;
const VERIFICATION_STATES = ["unverified", "source-reported", "independently-verified", "disputed", "insufficient-evidence"] as const;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isNonEmptyString);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && Number.isFinite(Date.parse(value));
}

/** Confirms stored bytes match acquisition digest; does not validate factual truth. */
export function verifyIntegrity(record: Pick<EvidenceRecord, "contentHash">, storedBytes: Uint8Array): boolean {
  return typeof record?.contentHash === "string" &&
    /^[a-f0-9]{64}$/.test(record.contentHash) &&
    storedBytes instanceof Uint8Array &&
    sha256Hex(storedBytes) === record.contentHash;
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

/**
 * Runtime validation for evidence arriving from untrusted parsers, APIs, and tools.
 * An empty error list means the record satisfies this structural contract only;
 * it does not establish source authenticity or factual truth.
 */
export function validateEvidenceRecord(record: unknown): string[] {
  const errors: string[] = [];
  if (!isObject(record)) return ["record must be an object"];

  if (!isNonEmptyString(record.id)) errors.push("id is required");
  if (!isNonEmptyString(record.sourceOrganization)) errors.push("sourceOrganization is required");

  if (!isNonEmptyString(record.sourceUrl)) {
    errors.push("sourceUrl is required");
  } else {
    try {
      const url = new URL(record.sourceUrl);
      if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password) {
        errors.push("sourceUrl must be an HTTP(S) URL without embedded credentials");
      }
    } catch {
      errors.push("sourceUrl must be an absolute HTTP(S) URL");
    }
  }

  if (!isTimestamp(record.acquiredAt)) errors.push("acquiredAt must be an ISO-compatible timestamp");
  if (record.publishedAt !== undefined && !isTimestamp(record.publishedAt)) {
    errors.push("publishedAt must be an ISO-compatible timestamp");
  }
  if (typeof record.contentHash !== "string" || !/^[a-f0-9]{64}$/.test(record.contentHash)) {
    errors.push("contentHash must be a SHA-256 hex digest");
  }
  if (typeof record.confidence !== "number" || !Number.isFinite(record.confidence) ||
      record.confidence < 0 || record.confidence > 1) {
    errors.push("confidence must be between 0 and 1");
  }
  if (!(LICENSE_STATUSES as readonly unknown[]).includes(record.licenseStatus)) {
    errors.push("licenseStatus is invalid");
  }
  if (!(RETRIEVAL_METHODS as readonly unknown[]).includes(record.retrievalMethod)) {
    errors.push("retrievalMethod is invalid");
  }
  if (!(VERIFICATION_STATES as readonly unknown[]).includes(record.verificationState)) {
    errors.push("verificationState is invalid");
  }

  if (record.advisoryMetadata !== undefined) {
    const metadata = record.advisoryMetadata;
    if (!isObject(metadata)) {
      errors.push("advisoryMetadata must be an object");
    } else {
      for (const field of ["sourceIdentifier", "advisoryId", "sourceConfidence", "schemaVersion", "parserVersion", "ingestionStatus", "licenseTermsNote"] as const) {
        if (!isNonEmptyString(metadata[field])) errors.push(`advisoryMetadata.${field} is required`);
      }
      if (!(["nvd", "osv", "cisa-kev", "cve-record", "vendor"] as readonly unknown[]).includes(metadata.source)) {
        errors.push("advisoryMetadata.source is invalid");
      }
      if (!(["authoritative-source", "vendor-source", "community-curated", "unknown"] as readonly unknown[]).includes(metadata.sourceConfidence)) {
        errors.push("advisoryMetadata.sourceConfidence is invalid");
      }
      if (!(["ingested", "partial", "rejected"] as readonly unknown[]).includes(metadata.ingestionStatus)) {
        errors.push("advisoryMetadata.ingestionStatus is invalid");
      }
      for (const field of ["sourceDocumentPath", "responseContentType", "responseEtag", "responseLastModified"] as const) {
        if (metadata[field] !== undefined && !isNonEmptyString(metadata[field])) errors.push(`advisoryMetadata.${field} must be non-empty when supplied`);
      }
    }
  }

  for (const field of ["relatedCves", "relatedCwes", "relatedTechnologies", "limitations"] as const) {
    if (!isStringArray(record[field])) errors.push(`${field} must be an array of non-empty strings`);
  }
  for (const field of ["documentRevision", "aiModelVersion", "aiSeed"] as const) {
    if (record[field] !== undefined && typeof record[field] !== "string") {
      errors.push(`${field} must be a string when provided`);
    }
  }
  return errors;
}

export const INTEGRITY_IS_NOT_TRUTH = true as const;
