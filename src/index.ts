// The domain-model VerificationState is the canonical root export.
// Provenance's narrower record state remains available under an explicit alias.
export {
  verifyIntegrity,
  sha256Hex,
  validateEvidenceRecord,
  INTEGRITY_IS_NOT_TRUTH,
} from "./evidence/provenance.js";
export type {
  EvidenceRecord,
  RetrievalMethod,
  VerificationState as EvidenceVerificationState,
} from "./evidence/provenance.js";

export * from "./evidence/store.js";
export * from "./integrations/contracts/index.js";
export * from "./intelligence/claims.js";
export * from "./intelligence/advisories.js";
export * from "./intelligence/source-client.js";
export * from "./intelligence/triage.js";
export * from "./intelligence/advisory-persistence.js";
export * from "./intelligence/correlation.js";
export * from "./intelligence/models/index.js";
export * from "./intelligence/decision-gate.js";
export * from "./authorization/index.js";
export * from "./integrations/watchtower/index.js";
export * from "./integrations/god-hand/index.js";
export * from "./integrations/registry.js";
