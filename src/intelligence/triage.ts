import { sha256Hex } from "../evidence/provenance.js";
import { EvidenceStore } from "../evidence/store.js";
import { evaluateDecision, type DecisionResult } from "./decision-gate.js";
import {
  reconstructVerifiedPersistedAdvisory,
} from "./advisory-persistence.js";
import type { NormalizedAdvisory } from "./advisories.js";
import { matchAdvisoryToIdentity, type AdvisoryIdentityCorrelation, type CorrelationDisposition } from "./correlation.js";
import type { PackageIdentity, SoftwareIdentity } from "./models/records.js";

export type InventorySource = "manual" | "cyclonedx" | "spdx" | "cmdb";

export interface InventoryEntry {
  entryId: string;
  assetId: string;
  identity: PackageIdentity | SoftwareIdentity;
  observedAt: string;
  sourceEvidenceId?: string;
  licenses?: readonly string[];
  limitations?: readonly string[];
}

export interface InventorySnapshot {
  snapshotId: string;
  capturedAt: string;
  source: InventorySource;
  sourceEvidenceId?: string;
  sourceDocumentSha256?: string;
  entries: readonly InventoryEntry[];
  limitations?: readonly string[];
}

export type ReviewPriority =
  | "urgent-human-review"
  | "high-human-review"
  | "evidence-needed"
  | "conflict-review"
  | "informational-review";

export type InterventionRecommendation =
  | "URGENT_HUMAN_REVIEW_AND_VENDOR_MITIGATION"
  | "HUMAN_PATCH_REVIEW"
  | "COLLECT_EXACT_VERSION_AND_PACKAGE_ID"
  | "ESCALATE_SOURCE_RANGE_CONFLICT"
  | "RETAIN_SOURCE_ASSERTION_AND_SEEK_INDEPENDENT_CONFIRMATION"
  | "VERIFY_VERSION_SCHEME_BEFORE_CLOSURE";

export interface TriageFinding {
  findingId: string;
  inventoryEntryId: string;
  assetId: string;
  advisoryId: string;
  source: NormalizedAdvisory["source"];
  sourceEvidenceId: string;
  sourceEvidenceIds: readonly string[];
  inventorySourceEvidenceId?: string;
  inventorySourceDocumentSha256?: string;
  inventoryLicenses?: readonly string[];
  inventoryEntryLimitations?: readonly string[];
  sourceUrl: string;
  sourceRecordSha256: string;
  sourceConfidence: NormalizedAdvisory["sourceConfidence"];
  sourceDocumentPath?: string;
  responseEtag?: string;
  identityName: string;
  identityVersion?: string;
  identityVendor?: string;
  identityEcosystem?: string;
  correlationDisposition: CorrelationDisposition;
  sourceListedInCisaKev: boolean;
  kevEvidenceIds: readonly string[];
  ransomwareCampaignUse?: string;
  ransomwareCampaignUseAssertions: readonly string[];
  sourceSeverity?: string;
  cvssVectors: readonly string[];
  reviewPriority: ReviewPriority;
  recommendedIntervention: InterventionRecommendation;
  decision: DecisionResult;
  limitations: readonly string[];
}

export interface TriageReport {
  snapshotId: string;
  inventorySource: InventorySource;
  inventorySnapshotHash: string;
  inventorySourceDocumentSha256?: string;
  inventoryEntryCount: number;
  advisoryEvidenceCount: number;
  assessedPairCount: number;
  findingCount: number;
  omittedPairCount: number;
  assessedAt: string;
  storeVerification: Awaited<ReturnType<EvidenceStore["verify"]>>;
  findings: readonly TriageFinding[];
  limitations: readonly string[];
}

const MAX_INVENTORY_ENTRIES = 100_000;
const MAX_INVENTORY_SNAPSHOT_BYTES = 32 * 1024 * 1024;
const MAX_ASSESSED_PAIRS = 1_000_000;
const INVENTORY_SOURCES: readonly InventorySource[] = ["manual", "cyclonedx", "spdx", "cmdb"];

function isPackageIdentity(identity: PackageIdentity | SoftwareIdentity): identity is PackageIdentity {
  return "ecosystem" in identity;
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const object = value as Record<string, unknown>;
    const fields = Object.keys(object).sort().map(key => `${JSON.stringify(key)}:${stableJson(object[key])}`);
    return `{${fields.join(",")}}`;
  }
  const encoded = JSON.stringify(value);
  if (encoded === undefined) throw new Error("INVENTORY_SNAPSHOT_NOT_SERIALIZABLE");
  return encoded;
}

function validateIdentity(identity: PackageIdentity | SoftwareIdentity): void {
  if (!identity || typeof identity !== "object" || typeof identity.name !== "string" || !identity.name.trim()) {
    throw new Error("INVENTORY_IDENTITY_NAME_REQUIRED");
  }
  if (typeof identity.schemaVersion !== "string" || !identity.schemaVersion.trim()) {
    throw new Error("INVENTORY_IDENTITY_SCHEMA_REQUIRED");
  }
  if (isPackageIdentity(identity)) {
    if (typeof identity.ecosystem !== "string" || !identity.ecosystem.trim() ||
        typeof identity.version !== "string" || !identity.version.trim()) {
      throw new Error("INVENTORY_PACKAGE_ECOSYSTEM_AND_VERSION_REQUIRED");
    }
    for (const field of ["vendor", "cpe", "purl"] as const) {
      if (identity[field] !== undefined && (typeof identity[field] !== "string" || !identity[field]!.trim())) {
        throw new Error(`INVENTORY_PACKAGE_${field.toUpperCase()}_INVALID`);
      }
    }
    for (const field of ["alternatePurls", "alternateCpes"] as const) {
      if (identity[field] !== undefined && (!Array.isArray(identity[field]) || identity[field]!.some(value => typeof value !== "string" || !value.trim()))) {
        throw new Error(`INVENTORY_PACKAGE_${field.toUpperCase()}_INVALID`);
      }
    }
  } else {
    for (const field of ["vendor", "version", "cpe", "purl"] as const) {
      if (identity[field] !== undefined && (typeof identity[field] !== "string" || !identity[field]!.trim())) {
        throw new Error(`INVENTORY_SOFTWARE_${field.toUpperCase()}_INVALID`);
      }
    }
    for (const field of ["alternatePurls", "alternateCpes"] as const) {
      if (identity[field] !== undefined && (!Array.isArray(identity[field]) || identity[field]!.some(value => typeof value !== "string" || !value.trim()))) {
        throw new Error(`INVENTORY_SOFTWARE_${field.toUpperCase()}_INVALID`);
      }
    }
  }
}

function validateSnapshot(snapshot: InventorySnapshot, evidenceIds: ReadonlySet<string>): void {
  if (typeof snapshot.snapshotId !== "string" || !snapshot.snapshotId.trim()) throw new Error("INVENTORY_SNAPSHOT_ID_REQUIRED");
  if (typeof snapshot.capturedAt !== "string" || !Number.isFinite(Date.parse(snapshot.capturedAt))) throw new Error("INVENTORY_CAPTURED_AT_INVALID");
  if (!(INVENTORY_SOURCES as readonly string[]).includes(snapshot.source)) throw new Error("INVENTORY_SOURCE_INVALID");
  if (!Array.isArray(snapshot.entries) || snapshot.entries.length > MAX_INVENTORY_ENTRIES) {
    throw new Error("INVENTORY_ENTRY_LIMIT_OR_SHAPE_INVALID");
  }
  if (snapshot.limitations !== undefined && (!Array.isArray(snapshot.limitations) ||
      snapshot.limitations.some(item => typeof item !== "string" || !item.trim()))) {
    throw new Error("INVENTORY_LIMITATIONS_INVALID");
  }
  if (snapshot.sourceEvidenceId !== undefined && (typeof snapshot.sourceEvidenceId !== "string" || !snapshot.sourceEvidenceId.trim())) {
    throw new Error("INVENTORY_SNAPSHOT_EVIDENCE_ID_INVALID");
  }
  if (snapshot.sourceDocumentSha256 !== undefined && !/^[a-f0-9]{64}$/.test(snapshot.sourceDocumentSha256)) {
    throw new Error("INVENTORY_SOURCE_DOCUMENT_HASH_INVALID");
  }
  if (snapshot.sourceEvidenceId && !evidenceIds.has(snapshot.sourceEvidenceId)) {
    throw new Error("INVENTORY_SNAPSHOT_EVIDENCE_NOT_FOUND");
  }
  const entryIds = new Set<string>();
  for (const entry of snapshot.entries) {
    if (!entry || typeof entry !== "object" || typeof entry.entryId !== "string" || !entry.entryId.trim() ||
        typeof entry.assetId !== "string" || !entry.assetId.trim()) throw new Error("INVENTORY_ENTRY_ID_REQUIRED");
    if (entryIds.has(entry.entryId)) throw new Error("INVENTORY_ENTRY_ID_DUPLICATE");
    entryIds.add(entry.entryId);
    if (typeof entry.observedAt !== "string" || !Number.isFinite(Date.parse(entry.observedAt))) throw new Error("INVENTORY_ENTRY_OBSERVED_AT_INVALID");
    validateIdentity(entry.identity);
    for (const field of ["licenses", "limitations"] as const) {
      if (entry[field] !== undefined && (!Array.isArray(entry[field]) || entry[field]!.some(value => typeof value !== "string" || !value.trim()))) {
        throw new Error(`INVENTORY_ENTRY_${field.toUpperCase()}_INVALID`);
      }
    }
    if (entry.sourceEvidenceId !== undefined && (typeof entry.sourceEvidenceId !== "string" || !entry.sourceEvidenceId.trim())) {
      throw new Error("INVENTORY_ENTRY_EVIDENCE_ID_INVALID");
    }
    for (const sourceEvidenceId of [entry.sourceEvidenceId, entry.identity.sourceEvidence?.evidenceId, snapshot.sourceEvidenceId]) {
      if (sourceEvidenceId && !evidenceIds.has(sourceEvidenceId)) {
        throw new Error("INVENTORY_ENTRY_EVIDENCE_NOT_FOUND");
      }
    }
  }
}

function recommendationFor(
  disposition: CorrelationDisposition,
  sourceListedInCisaKev: boolean,
): { reviewPriority: ReviewPriority; recommendedIntervention: InterventionRecommendation } {
  if (disposition === "SOURCE_ASSERTS_AFFECTED") {
    return sourceListedInCisaKev
      ? { reviewPriority: "urgent-human-review", recommendedIntervention: "URGENT_HUMAN_REVIEW_AND_VENDOR_MITIGATION" }
      : { reviewPriority: "high-human-review", recommendedIntervention: "HUMAN_PATCH_REVIEW" };
  }
  if (disposition === "PRODUCT_MATCH_VERSION_UNKNOWN") {
    return { reviewPriority: "evidence-needed", recommendedIntervention: "COLLECT_EXACT_VERSION_AND_PACKAGE_ID" };
  }
  if (disposition === "CONFLICTING_SOURCE_RANGE_ASSERTIONS") {
    return { reviewPriority: "conflict-review", recommendedIntervention: "ESCALATE_SOURCE_RANGE_CONFLICT" };
  }
  if (disposition === "SOURCE_ASSERTS_UNAFFECTED") {
    return { reviewPriority: "informational-review", recommendedIntervention: "RETAIN_SOURCE_ASSERTION_AND_SEEK_INDEPENDENT_CONFIRMATION" };
  }
  return { reviewPriority: "informational-review", recommendedIntervention: "VERIFY_VERSION_SCHEME_BEFORE_CLOSURE" };
}

function makeFinding(
  snapshot: InventorySnapshot,
  snapshotHash: string,
  entry: InventoryEntry,
  advisory: NormalizedAdvisory,
  evidenceId: string,
  correlation: AdvisoryIdentityCorrelation,
  kevContext: { evidenceIds: readonly string[]; ransomwareCampaignUseValues: readonly string[] },
): TriageFinding {
  const sourceListedInCisaKev = kevContext.evidenceIds.length > 0;
  const kevEvidenceIds = [...new Set(kevContext.evidenceIds)];
  const ransomwareCampaignUseAssertions = [...new Set([
    ...kevContext.ransomwareCampaignUseValues,
    ...(advisory.claims.find(claim => claim.kind === "ransomware-campaign-use")?.value
      ? [advisory.claims.find(claim => claim.kind === "ransomware-campaign-use")!.value] : []),
  ])];
  const ransomwareCampaignUse = ransomwareCampaignUseAssertions.length === 1 ? ransomwareCampaignUseAssertions[0] : undefined;
  const sourceSeverity = advisory.claims.find(claim => claim.kind === "severity")?.value;
  const cvssVectors = advisory.claims.filter(claim => claim.kind === "cvss-vector").map(claim => claim.value);
  const plan = recommendationFor(correlation.disposition, sourceListedInCisaKev);
  const identity = entry.identity;
  const inventorySourceEvidenceId = entry.sourceEvidenceId ?? identity.sourceEvidence?.evidenceId ?? snapshot.sourceEvidenceId;
  const subjectId = `${entry.assetId}:${entry.entryId}:${advisory.advisoryId}`;
  const sourceEvidenceIds = [evidenceId, ...kevEvidenceIds.filter(id => id !== evidenceId)];
  const decision = evaluateDecision({
    subjectId,
    sourceEvidenceIds,
    unresolvedConflictIds: [],
    hashVerificationFailed: false,
    sourceIdentityUnverified: true,
    evidenceStale: false,
    evidenceFreshnessUnknown: true,
    requiredFieldsMissing: identity.version === undefined,
    onlyAiGenerated: false,
    sourceUntrusted: false,
    independentVerificationPresent: false,
  });
  const findingId = `triage:${sha256Hex(new TextEncoder().encode([
    snapshotHash, entry.entryId, evidenceId, correlation.disposition, ...kevEvidenceIds,
  ].join("\0")))}`;
  return {
    findingId,
    inventoryEntryId: entry.entryId,
    assetId: entry.assetId,
    advisoryId: advisory.advisoryId,
    source: advisory.source,
    sourceEvidenceId: evidenceId,
    sourceEvidenceIds,
    ...(inventorySourceEvidenceId ? { inventorySourceEvidenceId } : {}),
    ...(snapshot.sourceDocumentSha256 ? { inventorySourceDocumentSha256: snapshot.sourceDocumentSha256 } : {}),
    ...(entry.licenses ? { inventoryLicenses: entry.licenses } : {}),
    ...(entry.limitations ? { inventoryEntryLimitations: entry.limitations } : {}),
    sourceUrl: advisory.canonicalUrl,
    sourceRecordSha256: advisory.rawRecordSha256,
    sourceConfidence: advisory.sourceConfidence,
    ...(advisory.sourceDocumentPath ? { sourceDocumentPath: advisory.sourceDocumentPath } : {}),
    ...(advisory.responseEtag ? { responseEtag: advisory.responseEtag } : {}),
    identityName: identity.name,
    ...(identity.version ? { identityVersion: identity.version } : {}),
    ...(!isPackageIdentity(identity) && identity.vendor ? { identityVendor: identity.vendor } : {}),
    ...(isPackageIdentity(identity) ? { identityEcosystem: identity.ecosystem } : {}),
    correlationDisposition: correlation.disposition,
    sourceListedInCisaKev,
    kevEvidenceIds,
    ...(ransomwareCampaignUse ? { ransomwareCampaignUse } : {}),
    ransomwareCampaignUseAssertions,
    ...(sourceSeverity ? { sourceSeverity } : {}),
    cvssVectors,
    ...plan,
    decision,
    limitations: [
      ...correlation.limitations,
      ...(snapshot.limitations ?? []),
      ...(entry.limitations ?? []),
      ...(ransomwareCampaignUseAssertions.length > 1
        ? ["CISA KEV snapshots disagree on ransomware campaign-use status; retain all assertions for human review."] : []),
      "Inventory completeness and collection method are caller-supplied and were not independently verified.",
      "Evidence freshness policy is not configured in this triage pass.",
      "Source identity and publisher authenticity are not independently verified.",
      "Decision gate requires independent verification; this report does not authorize remediation.",
    ],
  };
}

/**
 * Evidence-first triage over an explicitly supplied inventory snapshot.
 * It verifies the store once, reconstructs persisted advisories once, and
 * emits only product-correlated pairs. It never scans hosts or changes assets.
 */
export class TriageEngine {
  private readonly store: EvidenceStore;
  private readonly now: () => Date;

  constructor(store: EvidenceStore, now: () => Date = () => new Date()) {
    this.store = store;
    this.now = now;
  }

  async assessInventory(snapshot: InventorySnapshot): Promise<TriageReport> {
    const storeVerification = await this.store.verify();
    const evidence = this.store.listEvidence();
    const evidenceIds = new Set(evidence.map(record => record.id));
    validateSnapshot(snapshot, evidenceIds);
    const canonicalSnapshot = stableJson(snapshot);
    const snapshotBytes = new TextEncoder().encode(canonicalSnapshot);
    if (snapshotBytes.byteLength > MAX_INVENTORY_SNAPSHOT_BYTES) throw new Error("INVENTORY_SNAPSHOT_TOO_LARGE");
    const inventorySnapshotHash = sha256Hex(snapshotBytes);
    const advisoryEvidence = evidence.filter(record => record.advisoryMetadata !== undefined);
    const assessedPairCount = snapshot.entries.length * advisoryEvidence.length;
    if (assessedPairCount > MAX_ASSESSED_PAIRS) throw new Error("TRIAGE_ASSESSED_PAIR_LIMIT");
    const allClaims = snapshot.entries.length > 0 ? this.store.listClaims() : [];
    const claimsByEvidence = new Map<string, typeof allClaims>();
    for (const claim of allClaims) {
      const current = claimsByEvidence.get(claim.sourceEvidenceId) ?? [];
      current.push(claim);
      claimsByEvidence.set(claim.sourceEvidenceId, current);
    }
    const reconstructed = snapshot.entries.length === 0 ? [] : advisoryEvidence.map(record => ({
      evidence: record,
      advisory: reconstructVerifiedPersistedAdvisory(
        this.store, record.id, claimsByEvidence.get(record.id) ?? [], record,
      ).advisory,
    }));

    const kevByCve = new Map<string, { evidenceIds: string[]; ransomwareCampaignUseValues: string[] }>();
    for (const persisted of reconstructed) {
      if (persisted.advisory.source !== "cisa-kev" ||
          !persisted.advisory.claims.some(claim => claim.kind === "exploited-vulnerability")) continue;
      const current: { evidenceIds: string[]; ransomwareCampaignUseValues: string[] } =
        kevByCve.get(persisted.advisory.advisoryId) ?? { evidenceIds: [], ransomwareCampaignUseValues: [] };
      current.evidenceIds.push(persisted.evidence.id);
      const ransomwareUse = persisted.advisory.claims.find(claim => claim.kind === "ransomware-campaign-use")?.value;
      if (ransomwareUse && !current.ransomwareCampaignUseValues.includes(ransomwareUse)) {
        current.ransomwareCampaignUseValues.push(ransomwareUse);
      }
      kevByCve.set(persisted.advisory.advisoryId, current);
    }

    const findings: TriageFinding[] = [];
    for (const entry of snapshot.entries) {
      for (const persisted of reconstructed) {
        const correlation = matchAdvisoryToIdentity(persisted.advisory, entry.identity);
        if (correlation.disposition === "NO_PRODUCT_MATCH" ||
            correlation.disposition === "INSUFFICIENT_EVIDENCE") continue;
        findings.push(makeFinding(
          snapshot, inventorySnapshotHash, entry, persisted.advisory,
          persisted.evidence.id, correlation,
          kevByCve.get(persisted.advisory.advisoryId) ?? { evidenceIds: [], ransomwareCampaignUseValues: [] },
        ));
      }
    }
    return {
      snapshotId: snapshot.snapshotId,
      inventorySource: snapshot.source,
      inventorySnapshotHash,
      ...(snapshot.sourceDocumentSha256 ? { inventorySourceDocumentSha256: snapshot.sourceDocumentSha256 } : {}),
      inventoryEntryCount: snapshot.entries.length,
      advisoryEvidenceCount: advisoryEvidence.length,
      assessedPairCount,
      findingCount: findings.length,
      omittedPairCount: assessedPairCount - findings.length,
      assessedAt: this.now().toISOString(),
      storeVerification,
      findings,
      limitations: [
        ...(snapshot.limitations ?? []),
        "This is source-scoped triage, not a verified vulnerability verdict.",
        "Only supplied inventory entries were assessed; no host, network, or endpoint scanning occurred.",
        "Inventory bytes are hashed in the report but are not yet persisted by this triage module.",
        ...(!snapshot.sourceEvidenceId && !snapshot.entries.some(entry => entry.sourceEvidenceId || entry.identity.sourceEvidence?.evidenceId)
          ? ["Inventory snapshot is not linked to a durable source evidence record."] : []),
        "No remediation, configuration change, or external action was executed.",
        "No CVSS/EPSS aggregation or invented risk score is produced.",
      ],
    };
  }
}
