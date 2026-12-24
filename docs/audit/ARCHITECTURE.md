# Cryptnode Architecture

**Status:** FOUNDATION DESIGN — implementation is limited to initial contracts and evidence primitives.

## Logical flow
External sources -> ingestion boundary -> immutable original records -> provenance/integrity -> normalization -> intelligence claims -> correlation/risk -> defensive assessment and source-grounded research -> evidence-backed reports -> future REST/MCP/UI surfaces.

Tool adapters -> default-deny policy gate -> explicitly scoped defensive operations. Adapter outputs return through provenance capture.

## Trust boundaries
1. Network responses and downloaded documents are untrusted.
2. Parser output remains untrusted until schema and provenance validation.
3. Tool adapters are isolated execution boundaries with explicit permissions.
4. Model output is an untrusted hypothesis; it cannot authorize tools or change policy.
5. User asset inventory is confidential and separate from public source records.
6. UI status must derive from persisted verification records, never model assertions.

## Proposed modules
- src/core: validation, policy boundary, canonical serialization.
- src/evidence: provenance, content integrity, source revisions.
- src/intelligence: CVE/CWE/KEV/EPSS/advisory/software/hardware claims.
- src/defense: asset-scoped, authorized, non-destructive validation.
- src/ai: source-grounded research and uncertainty.
- src/interfaces: future REST/MCP/export boundaries.
- src/integrations: isolated adapters with pinned external tool versions.

Do not duplicate an existing compatible module. Map before moving or duplicating code.
