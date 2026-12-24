import { TextEncoder } from "node:util";
import { sha256Hex, type AdvisoryEvidenceMetadata, type EvidenceRecord } from "../evidence/provenance.js";
import { EvidenceStore } from "../evidence/store.js";
import type { IntelligenceClaim } from "./claims.js";
import { ADVISORY_PARSER_VERSION, ADVISORY_SCHEMA_VERSION } from "./advisories.js";
import type { AdvisoryClaim, AdvisoryIngestionResult, AdvisoryVersionRange, NormalizedAdvisory } from "./advisories.js";
import { matchAdvisoryToIdentity, type AdvisoryIdentityCorrelation } from "./correlation.js";
import type { PackageIdentity, SoftwareIdentity } from "./models/records.js";

export interface PersistedAdvisoryIngestion {
  evidence: EvidenceRecord;
  claims: readonly IntelligenceClaim[];
}

/**
 * Persist the exact source bytes first, then append each source-reported claim.
 * Deterministic IDs make retries safe after partial failure; no claim is promoted
 * to independently verified and no license status is inferred from free text.
 */
export async function persistAdvisoryIngestion(
  store: EvidenceStore,
  ingestion: AdvisoryIngestionResult,
): Promise<PersistedAdvisoryIngestion> {
  const { advisory, rawRecordBytes } = ingestion;
  const encoder = new TextEncoder();
  const evidenceKey = [
    advisory.sourceIdentifier,
    advisory.advisoryId,
    advisory.rawRecordSha256,
    advisory.retrievedAt,
    advisory.retrievalMethod,
    advisory.canonicalUrl,
    advisory.publisher,
    advisory.sourceConfidence,
    advisory.schemaVersion,
    advisory.parserVersion,
    advisory.licenseTermsNote,
    advisory.sourceDocumentPath ?? "",
    advisory.responseContentType ?? "",
    advisory.responseEtag ?? "",
    advisory.responseLastModified ?? "",
  ].join("\0");
  const evidenceId = `advisory:${sha256Hex(encoder.encode(evidenceKey))}`;
  const relatedCves = /^CVE-\d{4}-\d{4,}$/i.test(advisory.advisoryId)
    ? [advisory.advisoryId]
    : [];
  const evidence: EvidenceRecord = {
    id: evidenceId,
    sourceUrl: advisory.canonicalUrl,
    sourceOrganization: advisory.publisher,
    acquiredAt: advisory.retrievedAt,
    contentHash: advisory.rawRecordSha256,
    licenseStatus: "unknown",
    retrievalMethod: advisory.retrievalMethod,
    verificationState: "source-reported",
    relatedCves,
    relatedCwes: [],
    relatedTechnologies: [...advisory.products],
    confidence: 0,
    limitations: [
      `Source identifier: ${advisory.sourceIdentifier}; advisory ID: ${advisory.advisoryId}.`,
      ...advisory.limitations,
      `Source confidence category: ${advisory.sourceConfidence}; numeric evidence confidence is intentionally unassigned (0.0).`,
      `License terms note retained without legal interpretation: ${advisory.licenseTermsNote}`,
      `Normalized using schema ${advisory.schemaVersion} and parser ${advisory.parserVersion}.`,
      "SHA-256 integrity does not authenticate the publisher or establish factual truth.",
    ],
    ...(advisory.publishedAt ? { publishedAt: advisory.publishedAt } : {}),
    advisoryMetadata: {
      source: advisory.source,
      sourceIdentifier: advisory.sourceIdentifier,
      advisoryId: advisory.advisoryId,
      sourceConfidence: advisory.sourceConfidence,
      schemaVersion: advisory.schemaVersion,
      parserVersion: advisory.parserVersion,
      ingestionStatus: advisory.ingestionStatus,
      licenseTermsNote: advisory.licenseTermsNote,
      ...(advisory.sourceDocumentPath ? { sourceDocumentPath: advisory.sourceDocumentPath } : {}),
      ...(advisory.responseContentType ? { responseContentType: advisory.responseContentType } : {}),
      ...(advisory.responseEtag ? { responseEtag: advisory.responseEtag } : {}),
      ...(advisory.responseLastModified ? { responseLastModified: advisory.responseLastModified } : {}),
    } satisfies AdvisoryEvidenceMetadata,
    ...(advisory.modifiedAt ? { documentRevision: advisory.modifiedAt } : {}),
  };
  const storedEvidence = await store.recordEvidence(evidence, rawRecordBytes);

  const claimInputs: Array<{ kind: IntelligenceClaim["kind"]; value: unknown; sourcePath: string }> = [
    ...advisory.claims.map(sourceClaim => ({
      kind: sourceClaim.kind,
      value: sourceClaim.value,
      sourcePath: sourceClaim.sourcePath,
    })),
    ...advisory.versionRanges.map((range, index) => ({
      kind: "version-range" as const,
      value: range,
      sourcePath: `versionRanges[${index}]`,
    })),
    ...advisory.versionRanges.flatMap((range, index) => {
      const fixed = range.fixed ?? range.versionEndExcluding;
      if (!fixed) return [];
      const boundaryField = range.fixed ? "fixed" : "versionEndExcluding";
      return [{
        kind: "fixed-version" as const,
        value: {
          product: range.product,
          version: fixed,
          versionType: range.versionType ?? range.rangeType ?? "unknown",
        },
        sourcePath: `versionRanges[${index}].${boundaryField}`,
      }];
    }),
  ];

  const storedClaims: IntelligenceClaim[] = [];
  for (const sourceClaim of claimInputs) {
    const serializedValue = JSON.stringify(sourceClaim.value);
    if (serializedValue === undefined) throw new Error("ADVISORY_CLAIM_VALUE_NOT_SERIALIZABLE");
    const claimKey = [
      evidenceId, sourceClaim.sourcePath, sourceClaim.kind, serializedValue,
    ].join("\0");
    const claim: IntelligenceClaim = {
      id: `advisory-claim:${sha256Hex(encoder.encode(claimKey))}`,
      subjectId: advisory.advisoryId,
      kind: sourceClaim.kind,
      value: sourceClaim.value,
      sourceEvidenceId: evidenceId,
      sourceName: advisory.publisher,
      sourcePath: sourceClaim.sourcePath,
      observedAt: advisory.retrievedAt,
      verification: "source-reported",
    };
    storedClaims.push(await store.appendClaim(claim));
  }
  return { evidence: storedEvidence, claims: storedClaims };
}

export interface PersistedAdvisoryCorrelation {
  evidenceId: string;
  correlation: AdvisoryIdentityCorrelation;
}

/**
 * Rebuild the normalized advisory view from durable evidence metadata and
 * append-only claims, then run the same source-scoped correlation function.
 * No raw source bytes are reinterpreted or fetched during this operation.
 */
export interface ReconstructedPersistedAdvisory {
  evidence: EvidenceRecord;
  advisory: NormalizedAdvisory;
}

/**
 * Reconstruct an advisory after the caller has verified the evidence store.
 * Source-reported claims must remain linked to the same advisory, publisher,
 * and acquisition event; malformed persisted ranges fail closed.
 */
export function reconstructVerifiedPersistedAdvisory(
  store: EvidenceStore,
  evidenceId: string,
  persistedClaims?: readonly IntelligenceClaim[],
  evidenceRecord?: EvidenceRecord,
): ReconstructedPersistedAdvisory {
  const evidence = evidenceRecord ?? store.listEvidence().find(record => record.id === evidenceId);
  if (!evidence || evidence.id !== evidenceId) throw new Error("PERSISTED_ADVISORY_EVIDENCE_NOT_FOUND");
  const metadata = evidence.advisoryMetadata;
  if (!metadata) throw new Error("PERSISTED_EVIDENCE_IS_NOT_AN_ADVISORY");
  const claims = (persistedClaims ?? store.listClaims()).filter(claim => claim.sourceEvidenceId === evidenceId && claim.verification === "source-reported");
  if (claims.some(claim => claim.subjectId !== metadata.advisoryId ||
      claim.sourceName !== evidence.sourceOrganization || claim.observedAt !== evidence.acquiredAt ||
      claim.sourcePath === undefined)) {
    throw new Error("PERSISTED_ADVISORY_CLAIM_PROVENANCE_MISMATCH");
  }

  const versionRanges = claims
    .filter(claim => claim.kind === "version-range")
    .map(claim => {
      if (typeof claim.value !== "object" || claim.value === null || Array.isArray(claim.value) ||
          typeof (claim.value as { product?: unknown }).product !== "string") {
        throw new Error("PERSISTED_ADVISORY_VERSION_RANGE_INVALID");
      }
      const range = claim.value as Record<string, unknown>;
      const optionalFields = [
        "ecosystem", "packageName", "packagePurl", "cpeCriteria", "version", "versionType",
        "rangeType", "introduced", "fixed", "lastAffected", "limit", "versionStartIncluding",
        "versionStartExcluding", "versionEndIncluding", "versionEndExcluding", "status",
      ];
      if (optionalFields.some(field => range[field] !== undefined && typeof range[field] !== "string")) {
        throw new Error("PERSISTED_ADVISORY_VERSION_RANGE_INVALID");
      }
      return range as unknown as AdvisoryVersionRange;
    });

  const sourceClaims = claims
    .filter(claim => claim.kind !== "version-range" &&
      !(claim.kind === "fixed-version" && claim.sourcePath?.startsWith("versionRanges[")))
    .filter(claim => claim.sourcePath !== undefined)
    .map(claim => {
      const value = typeof claim.value === "string" ? claim.value : JSON.stringify(claim.value);
      if (value === undefined) throw new Error("PERSISTED_ADVISORY_CLAIM_NOT_SERIALIZABLE");
      const sourceClaim: AdvisoryClaim = {
        kind: claim.kind as AdvisoryClaim["kind"],
        value,
        sourcePath: claim.sourcePath!,
      };
      return sourceClaim;
    });

  const advisory: NormalizedAdvisory = {
    schemaVersion: metadata.schemaVersion as typeof ADVISORY_SCHEMA_VERSION,
    source: metadata.source,
    sourceIdentifier: metadata.sourceIdentifier,
    advisoryId: metadata.advisoryId,
    canonicalUrl: evidence.sourceUrl,
    publisher: evidence.sourceOrganization,
    retrievedAt: evidence.acquiredAt,
    retrievalMethod: evidence.retrievalMethod,
    products: evidence.relatedTechnologies,
    versionRanges,
    claims: sourceClaims,
    sourceConfidence: metadata.sourceConfidence,
    rawRecordSha256: evidence.contentHash,
    parserVersion: metadata.parserVersion as typeof ADVISORY_PARSER_VERSION,
    licenseTermsNote: metadata.licenseTermsNote,
    ingestionStatus: metadata.ingestionStatus,
    ...(metadata.sourceDocumentPath ? { sourceDocumentPath: metadata.sourceDocumentPath } : {}),
    ...(metadata.responseContentType ? { responseContentType: metadata.responseContentType } : {}),
    ...(metadata.responseEtag ? { responseEtag: metadata.responseEtag } : {}),
    ...(metadata.responseLastModified ? { responseLastModified: metadata.responseLastModified } : {}),
    limitations: evidence.limitations,
    ...(evidence.publishedAt ? { publishedAt: evidence.publishedAt } : {}),
    ...(evidence.documentRevision ? { modifiedAt: evidence.documentRevision } : {}),
  };
  return { evidence, advisory };
}

/**
 * Verify the complete append-only evidence store before correlating a persisted
 * advisory. The source parser is not rerun and no network access occurs.
 */
export async function correlatePersistedAdvisory(
  store: EvidenceStore,
  evidenceId: string,
  identity: PackageIdentity | SoftwareIdentity,
): Promise<PersistedAdvisoryCorrelation> {
  await store.verify();
  const { advisory } = reconstructVerifiedPersistedAdvisory(store, evidenceId);
  return {
    evidenceId,
    correlation: matchAdvisoryToIdentity(advisory, identity),
  };
}
