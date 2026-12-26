export type HarnessAcceptanceStatus =
  | "ACCEPTED WITH RESTRICTIONS"
  | "NOT RUN"
  | "BLOCKED"
  | "RESEARCH ONLY"
  | "REJECTED";

export interface HarnessLockEntry {
  id: string;
  repository: string;
  revision: string;
  revisionKind: string;
  license: string;
  readmeBlob: string;
  licenseBlob: string;
  status: HarnessAcceptanceStatus;
  role: string;
  permittedMode: string[];
  blockedMode: string[];
  notes: string[];
}

export interface HarnessLock {
  schemaVersion: "1.0.0";
  targetRepository: string;
  targetBase: { branch: string; commit: string };
  policy: {
    defaultStatus: "NOT RUN";
    requireImmutableCommit: true;
    requireLicenseFileEvidence: true;
    requireIndependentAcceptance: true;
    integrityDoesNotEstablishTruth: true;
    upstreamSourceIsUntrustedData: true;
    noImplicitPermissionInheritance: true;
    unknownAdaptersDenied: true;
  };
  entries: HarnessLockEntry[];
}

const ACCEPTANCE_STATUSES = new Set<HarnessAcceptanceStatus>([
  "ACCEPTED WITH RESTRICTIONS", "NOT RUN", "BLOCKED", "RESEARCH ONLY", "REJECTED"
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSha(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{40}$/.test(value);
}

function stringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === "string" && item.length > 0);
}

/**
 * Validate the committed harness lock before a caller uses it to display or
 * schedule integrations. This is structural validation only: it does not
 * verify remote Git objects, licenses, or the truth of producer claims.
 */
export function validateHarnessLock(value: unknown): HarnessLock {
  if (!isRecord(value)) throw new Error("Harness lock must be an object");
  if (value.schemaVersion !== "1.0.0") throw new Error("Unsupported harness lock schemaVersion");
  if (typeof value.targetRepository !== "string" || !value.targetRepository.trim()) {
    throw new Error("Harness lock targetRepository is required");
  }
  if (!isRecord(value.targetBase) || value.targetBase.branch !== "main" || !isSha(value.targetBase.commit)) {
    throw new Error("Harness lock targetBase must identify main and a 40-character commit SHA");
  }
  if (!isRecord(value.policy)) throw new Error("Harness lock policy is required");
  const policy = value.policy;
  const requiredPolicy = [
    "requireImmutableCommit", "requireLicenseFileEvidence", "requireIndependentAcceptance",
    "integrityDoesNotEstablishTruth", "upstreamSourceIsUntrustedData",
    "noImplicitPermissionInheritance", "unknownAdaptersDenied"
  ] as const;
  if (policy.defaultStatus !== "NOT RUN" ||
      requiredPolicy.some(key => policy[key] !== true)) {
    throw new Error("Harness lock policy must remain fail-closed");
  }
  if (!Array.isArray(value.entries) || value.entries.length === 0) {
    throw new Error("Harness lock entries must be a non-empty array");
  }

  const ids = new Set<string>();
  const repositories = new Set<string>();
  const entries = value.entries.map((candidate, index): HarnessLockEntry => {
    if (!isRecord(candidate)) throw new Error(`Harness entry ${index} must be an object`);
    const requiredStrings = ["id", "repository", "revisionKind", "license", "status", "role"];
    for (const key of requiredStrings) {
      if (typeof candidate[key] !== "string" || !candidate[key].trim()) {
        throw new Error(`Harness entry ${index} requires ${key}`);
      }
    }
    if (!isSha(candidate.revision) || !isSha(candidate.readmeBlob) || !isSha(candidate.licenseBlob)) {
      throw new Error(`Harness entry ${index} has a malformed immutable SHA`);
    }
    if (!stringArray(candidate.permittedMode) || !stringArray(candidate.blockedMode) || !stringArray(candidate.notes)) {
      throw new Error(`Harness entry ${index} mode and notes fields must be string arrays`);
    }
    const status = candidate.status as HarnessAcceptanceStatus;
    if (!ACCEPTANCE_STATUSES.has(status)) throw new Error(`Harness entry ${index} has an unknown acceptance status`);
    const id = candidate.id as string;
    const repository = candidate.repository as string;
    if (ids.has(id)) throw new Error(`Duplicate harness id: ${id}`);
    if (repositories.has(repository)) throw new Error(`Duplicate harness repository: ${repository}`);
    ids.add(id);
    repositories.add(repository);
    if ((status === "NOT RUN" || status === "BLOCKED" || status === "REJECTED") && candidate.permittedMode.length !== 0) {
      throw new Error(`Harness ${id} cannot declare permitted modes while status is ${status}`);
    }
    return {
      id, repository, revision: candidate.revision,
      revisionKind: candidate.revisionKind as string,
      license: candidate.license as string,
      readmeBlob: candidate.readmeBlob, licenseBlob: candidate.licenseBlob,
      status, role: candidate.role as string,
      permittedMode: candidate.permittedMode, blockedMode: candidate.blockedMode,
      notes: candidate.notes
    };
  });

  return {
    schemaVersion: "1.0.0",
    targetRepository: value.targetRepository,
    targetBase: { branch: "main", commit: value.targetBase.commit },
    policy: {
      defaultStatus: "NOT RUN",
      requireImmutableCommit: true,
      requireLicenseFileEvidence: true,
      requireIndependentAcceptance: true,
      integrityDoesNotEstablishTruth: true,
      upstreamSourceIsUntrustedData: true,
      noImplicitPermissionInheritance: true,
      unknownAdaptersDenied: true
    },
    entries
  };
}
