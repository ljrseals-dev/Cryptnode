import { TextEncoder } from "node:util";
import { sha256Hex, type EvidenceRecord } from "../evidence/provenance.js";
import { EvidenceStore } from "../evidence/store.js";
import type { IntelligenceClaim } from "./claims.js";
import type { AdvisoryIngestionResult } from "./advisories.js";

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
