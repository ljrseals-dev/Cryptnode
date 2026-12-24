# Intelligence Engine 03

## Principles

1. Source records ≠ assessments ≠ AI conclusions.
2. Preserve original bytes and hashes.
3. Never silently resolve conflicts.
4. Default decision gate outcome under uncertainty: INSUFFICIENT_EVIDENCE.
5. Offline-first: operate on previously acquired evidence without network.

## Domain models (schema 1.0.0)

See `src/intelligence/models/records.ts`:

- CveRecord, CweRecord, CvssV31, CvssV40, CisaKevEntry, EpssScore
- VendorAdvisory, SoftwareIdentity, PackageIdentity, SbomComponent
- VulnerabilityAssessment (derived)
- SourceEvidenceEnvelope

## Decision gate

`evaluateDecision()` returns one of:

- SUPPORTED
- CONTRADICTED
- INSUFFICIENT_EVIDENCE
- NOT_ASSESSED

AI-only material cannot produce SUPPORTED.

## Claims

`preserveConflictingClaims` keeps all competing values visible.

## Gaps

- No live source adapters yet (NVD, CVE.org, EPSS, OSV, GitHub Advisories).
- No durable offline store.
- No formal conflict-resolution event records beyond claim preservation.
