# Cryptnode Intelligence Engine 02

**Architecture status:** foundation contracts only; not production-ready.

## Design principle

Cryptnode stores evidence and assertions separately. It does not turn model-generated text into a verified fact. Every assertion must retain its source, observation/publication times, original value, and verification state. Conflicting claims coexist until a documented, reviewable resolution is recorded.

## Proposed record layers

### 1. Immutable source evidence

An evidence envelope should include:

- Stable evidence ID and schema version.
- Original bytes or immutable object-store reference.
- SHA-256 of the exact retained bytes.
- Source URL and source organization/producer identity.
- Acquisition timestamp and source publication timestamp.
- Collection method and collector identity/version.
- License/rights classification.
- Verification state, confidence, and limitations.
- Links to related CVEs, CWEs, software identities, and claims.

The existing `EvidenceRecord` in `src/evidence/provenance.ts` is an initial structural contract. It does not persist original bytes, authenticate the source, or establish factual truth. Its `contentHash` field alone does not prove a claim.

### 2. Vulnerability intelligence records

Add versioned, validated records for:

- **CVE:** identifier, published/modified timestamps, descriptions, references, affected product assertions, source identity.
- **CWE:** identifier, taxonomy version, relationship to vulnerability claims.
- **CVSS:** version, vector string, calculated score, severity, scoring source, assessment timestamp.
- **CISA KEV:** catalog observation, date added, due date, required action, source revision.
- **EPSS:** probability observation, model/version, observation date, source revision.
- **Vendor advisory:** vendor/product identity, advisory identifier, affected/fixed ranges, publication/revision metadata.
- **Software identity:** ecosystem, package name, namespace, version, package URL (purl), hashes, supplier, and SBOM provenance.

These are design targets, not currently implemented schemas or ingestion clients.

### 3. Claims and conflicts

The current `IntelligenceClaim` and `preserveConflictingClaims` helper provide a minimal in-memory filter. They do not validate the claim, persist it, or record resolution history.

A complete claim record should preserve:

- Claim ID, subject ID, kind, exact asserted value.
- Source evidence ID and producer/source identity.
- Published, acquired, and observed timestamps.
- Original source payload reference.
- Verification status and independent assessor.
- Supersedes/contradicts relationships without destructive replacement.

A conflict resolution is a separate append-only event with resolver identity, timestamp, rationale, evidence references, and policy/version. It must never erase the original claims. Conflicting CVSS vectors or severity values must remain queryable side by side.

### 4. Assessment and model output

Model-generated conclusions are a distinct assessment type, never a source record. Record model/provider/version, prompt or procedure version, input evidence IDs, output hash, timestamp, uncertainty, and limitations. A model cannot set source verification state or authorize scanning.

The explicit decision vocabulary must include:

- `SUPPORTED` — source-backed under a documented rule.
- `CONTRADICTED` — evidence conflicts with the proposition.
- `INSUFFICIENT_EVIDENCE` — evidence is absent, weak, stale, or contradictory without a justified resolution.
- `NOT_ASSESSED` — no assessment has been performed.

Only `INSUFFICIENT_EVIDENCE` is requested as a mandatory fail-closed outcome in this phase; the broader vocabulary remains a design proposal.

## Proposed processing path

1. Acquire from an explicitly configured source; no implicit network fetch.
2. Preserve original bytes and acquisition metadata before parsing.
3. Calculate SHA-256 over retained bytes.
4. Validate schema and source identity independently.
5. Normalize to typed vulnerability records without discarding original source claims.
6. Link claims to software identities and evidence IDs.
7. Detect conflicts; append conflict relationships, never overwrite.
8. Assess evidence sufficiency; emit `INSUFFICIENT_EVIDENCE` when the gate is not met.
9. Produce human-reviewable assessments with complete provenance.

## Current implementation

- Present: evidence record interface, SHA-256 helper, structural validator, generic claim interface/filter, integration adapters.
- Missing: durable evidence store, source signature/authentication, schema migrations, CVE/CWE/CVSS/KEV/EPSS domain schemas, software identity graph, conflict persistence/resolution events, model assessment records, explicit insufficiency decision function, API/UI, and offline snapshots.

## Non-goals

The intelligence engine is not an autonomous security authority. It does not execute remediation, enforce containment, or allow a model to determine policy. It produces traceable evidence and assessments for independent review.
