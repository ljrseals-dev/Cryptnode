/**
 * Typed, versioned vulnerability intelligence domain models.
 * Source records are distinct from assessments / AI conclusions.
 */

export const SCHEMA_VERSION = "1.0.0" as const;

export type VerificationState =
  | "unverified"
  | "source-reported"
  | "hash-verified"
  | "independently-verified"
  | "disputed"
  | "stale"
  | "rejected";

export interface SourceEvidenceRef {
  evidenceId: string;
  sourceIdentity: string;
  sourceUrl?: string;
  contentHash: string; // SHA-256 of retained bytes
  acquiredAt: string;
  publishedAt?: string;
  schemaVersion: string;
}

/** 1. CVE record (source) */
export interface CveRecord {
  schemaVersion: typeof SCHEMA_VERSION;
  cveId: string; // CVE-YYYY-NNNN+
  description?: string;
  publishedAt?: string;
  lastModifiedAt?: string;
  state?: string;
  assigner?: string;
  references?: readonly string[];
  sourceEvidence: SourceEvidenceRef;
}

/** 2. CWE record */
export interface CweRecord {
  schemaVersion: typeof SCHEMA_VERSION;
  cweId: string; // CWE-NNN
  name?: string;
  description?: string;
  sourceEvidence: SourceEvidenceRef;
}

/** 3. CVSS v3.1 */
export interface CvssV31 {
  schemaVersion: typeof SCHEMA_VERSION;
  vectorString: string;
  baseScore: number;
  baseSeverity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  attackVector?: string;
  attackComplexity?: string;
  privilegesRequired?: string;
  userInteraction?: string;
  scope?: string;
  confidentialityImpact?: string;
  integrityImpact?: string;
  availabilityImpact?: string;
  sourceEvidence: SourceEvidenceRef;
}

/** 4. CVSS v4.0 */
export interface CvssV40 {
  schemaVersion: typeof SCHEMA_VERSION;
  vectorString: string;
  baseScore: number;
  baseSeverity?: string;
  sourceEvidence: SourceEvidenceRef;
}

/** 5. CISA KEV */
export interface CisaKevEntry {
  schemaVersion: typeof SCHEMA_VERSION;
  cveId: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
  sourceEvidence: SourceEvidenceRef;
}

/** 6. EPSS */
export interface EpssScore {
  schemaVersion: typeof SCHEMA_VERSION;
  cveId: string;
  epss: number; // 0..1
  percentile?: number;
  scoreDate?: string;
  sourceEvidence: SourceEvidenceRef;
}

/** 7. Vendor advisory */
export interface VendorAdvisory {
  schemaVersion: typeof SCHEMA_VERSION;
  advisoryId: string;
  vendor: string;
  title?: string;
  publishedAt?: string;
  severity?: string;
  affectedProducts?: readonly string[];
  cveIds?: readonly string[];
  sourceEvidence: SourceEvidenceRef;
}

/** 8. Software identity */
export interface SoftwareIdentity {
  schemaVersion: typeof SCHEMA_VERSION;
  name: string;
  vendor?: string;
  version?: string;
  cpe?: string;
  purl?: string;
  alternatePurls?: readonly string[];
  alternateCpes?: readonly string[];
  sourceEvidence?: SourceEvidenceRef;
}

/** 9. Package identity */
export interface PackageIdentity {
  schemaVersion: typeof SCHEMA_VERSION;
  name: string;
  ecosystem: string; // npm, pypi, go, maven, ...
  version: string;
  vendor?: string;
  purl?: string;
  cpe?: string;
  alternatePurls?: readonly string[];
  alternateCpes?: readonly string[];
  hashes?: readonly { alg: string; value: string }[];
  sourceEvidence?: SourceEvidenceRef;
}

/** 10. SBOM component */
export interface SbomComponent {
  schemaVersion: typeof SCHEMA_VERSION;
  bomRef: string;
  type: string;
  name: string;
  version?: string;
  purl?: string;
  cpe?: string;
  licenses?: readonly string[];
  sourceEvidence?: SourceEvidenceRef;
}

/**
 * 11. Vulnerability assessment — derived, not a source record.
 * Must never be treated as original evidence.
 */
export interface VulnerabilityAssessment {
  schemaVersion: typeof SCHEMA_VERSION;
  assessmentId: string;
  subjectCveId?: string;
  subjectPackage?: PackageIdentity;
  severity?: string;
  confidence: number; // 0..1
  method: "source-derived" | "scanner" | "ai-generated" | "human-review";
  claims: readonly string[]; // claim IDs
  evidenceRefs: readonly string[];
  producedAt: string;
  producerIdentity: string;
  limitations: readonly string[];
}

/** 12. Source evidence envelope (links to durable store) */
export interface SourceEvidenceEnvelope {
  schemaVersion: typeof SCHEMA_VERSION;
  evidenceId: string;
  sourceIdentity: string;
  sourceUrl?: string;
  contentHash: string;
  acquiredAt: string;
  publishedAt?: string;
  collectionMethod: "api" | "fixture" | "manual" | "offline-cache";
  collectorVersion: string;
  verificationState: VerificationState;
  confidence: number;
  classification?: string;
  licenseOrRights?: string;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const CWE_RE = /^CWE-\d+$/i;

export function isValidCveId(id: string): boolean {
  return CVE_RE.test(id);
}

export function isValidCweId(id: string): boolean {
  return CWE_RE.test(id);
}

export function assertCveId(id: string): void {
  if (!isValidCveId(id)) throw new Error(`Invalid CVE identifier: ${id}`);
}

export function assertCweId(id: string): void {
  if (!isValidCweId(id)) throw new Error(`Invalid CWE identifier: ${id}`);
}
