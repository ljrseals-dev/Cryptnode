import { createHash } from "node:crypto";

export type VerificationState = "unverified" | "source-reported" | "independently-verified" | "disputed" | "insufficient-evidence";
export type RetrievalMethod = "api" | "bulk-download" | "manual" | "vendor-advisory" | "public-disclosure" | "unknown";

export interface EvidenceRecord {
  id: string; sourceUrl: string; sourceOrganization: string; acquiredAt: string;
  publishedAt?: string; contentHash: string; documentRevision?: string;
  licenseStatus: "public" | "restricted" | "unknown" | "internal";
  retrievalMethod: RetrievalMethod; verificationState: VerificationState;
  relatedCves: string[]; relatedCwes: string[]; relatedTechnologies: string[];
  confidence: number; limitations: string[]; aiModelVersion?: string; aiSeed?: string;
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

/** Confirms stored bytes match acquisition digest; does not validate factual truth. */
export function verifyIntegrity(record: Pick<EvidenceRecord, "contentHash">, storedBytes: Uint8Array): boolean {
  return /^[a-f0-9]{64}$/.test(record.contentHash) && sha256Hex(storedBytes) === record.contentHash;
}

export function validateEvidenceRecord(record: EvidenceRecord): string[] {
  const errors: string[] = [];
  if (!record.id.trim()) errors.push("id is required");
  if (!record.sourceUrl.trim()) errors.push("sourceUrl is required");
  if (!Number.isFinite(record.confidence) || record.confidence < 0 || record.confidence > 1) errors.push("confidence must be between 0 and 1");
  if (!/^[a-f0-9]{64}$/.test(record.contentHash)) errors.push("contentHash must be a SHA-256 hex digest");
  if (Number.isNaN(Date.parse(record.acquiredAt))) errors.push("acquiredAt must be an ISO-compatible timestamp");
  if (record.publishedAt && Number.isNaN(Date.parse(record.publishedAt))) errors.push("publishedAt must be an ISO-compatible timestamp");
  return errors;
}
export const INTEGRITY_IS_NOT_TRUTH = true as const;
