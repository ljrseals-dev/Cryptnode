# Cryptnode Implementation Matrix 04

**Baseline:** `6351f719a422239ba05abbc49e7e6a20b8dd1590`  
**Authoritative narrative:** [CRYPTNODE_RECOVERY_04.md](./CRYPTNODE_RECOVERY_04.md)  
**Inspection date:** 2026-12-24

| Capability | Status | Current evidence | Next acceptance gate |
|---|---|---|---|
| TypeScript strict build | IMPLEMENTED — VERIFIED (CI) | PR #21; exact-head run 51524450885 | Preserve strict typecheck on each PR |
| Reproducible npm install | IMPLEMENTED — VERIFIED (CI) | package-lock.json; npm ci --ignore-scripts in CI | Audit lockfile provenance/registry configuration |
| Python inference gateway | IMPLEMENTED — VERIFIED (CI) | services/inference; run 51524450885 | End-to-end against explicitly supplied local backend |
| Portable inference backends | PARTIAL | Inference portability docs and gateway | Test backend negotiation and capability matrix |
| Evidence schema/hash validation | IMPLEMENTED — VERIFIED (CI) | src/evidence/provenance.ts | Connect to durable immutable persistence |
| Durable append-only evidence | PLANNED | No durable store in current source | Crash-safe store, content addressing, recovery, audit events |
| Conflict-preserving claims | PARTIAL | src/intelligence/claims.ts | Durable conflict and resolution event records |
| Vulnerability domain models | IMPLEMENTED — NOT VERIFIED independently | src/intelligence/models | Full correlation and source validation |
| Decision gate | IMPLEMENTED — NOT VERIFIED independently | src/intelligence/decision-gate.ts | Connect to actual evidence pipeline |
| NVD normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | src/intelligence/advisories.ts; PR #22 | Live acquisition and durable source retention |
| OSV normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Source-specific matching and range evaluation |
| CISA KEV normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Preserve KEV status separately from version applicability |
| CVE JSON 5.x normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Publisher/source verification |
| Vendor JSON normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Vendor-specific schema contracts |
| Live advisory acquisition | PLANNED | Explicitly not in PR #22 | Allow-listed collector with SSRF/redirect/time/size controls |
| EPSS/GHSA/CWE adapters | PLANNED | Not in current normalizer set | Deterministic source fixtures and provenance |
| Watchtower adapter | IMPLEMENTED — VERIFIED (fixture CI) | src/integrations/watchtower | Authorization before process spawn |
| God Hand replay adapter | IMPLEMENTED — VERIFIED (fixture CI) | src/integrations/god-hand | Authorization before process spawn |
| Authorization engine | IMPLEMENTED — PARTIAL integration | src/authorization/engine.ts + adapter-gate.ts | Host-supplied request is not authenticated; audit remains in-memory |
| Watchtower authorization gate | IMPLEMENTED ON REC-04A BRANCH — CI VERIFIED | `adapter-gate.ts`; required auth + workspaceRoot | Runs 51528082494, 51528082440, 51528082517 passed; trusted approval authority remains outstanding |
| God Hand authorization gate | IMPLEMENTED ON REC-04A BRANCH — CI PENDING | `adapter-gate.ts`; required auth + workspaceRoot | Exact-head CI, trusted approval authority remains outstanding |
| OS-enforced isolation | BLOCKED / PLANNED | No worker sandbox in adapter code | Disposable isolated worker; fail closed without supported controls |
| Static SCA inventory | PLANNED | No complete implementation found | Read-only npm/Python manifests and lockfiles |
| Hostile font/document inspection | PLANNED | No bounded parser worker found | Isolated resource-limited inspection |
| Credential exposure correlation | PLANNED | No complete implementation found | Synthetic fixtures, redaction, no real secret access |
| Human-approved incident response | PARTIAL / PLANNED | Authorization primitives only | Approval lifecycle, expiry, replay protection, durable audit |
| CI/SBOM | PARTIAL | Node and Python CI jobs; no current retained SBOM evidence found | Generate and retain CycloneDX SBOM |
| Apple Cider autonomous work orders | NOT RUN | Contract exists; model-backed execution not evidenced | Recorded run, evidence bundle, dual independent PASS, blind replay |
| DawChecker tooling candidate | BLOCKED | Open source-assessment PR | Resolve A3; A4–A7 in disposable environment; no adapter until accepted |

## Interpretation

“Verified (CI)” means the cited GitHub Actions job ran successfully for the relevant commit. It does not mean independent security review, production suitability, OS isolation, live feed acquisition, or end-to-end operational acceptance.

For complete source-level findings, historical reconciliation, and milestone dependencies, see [CRYPTNODE_RECOVERY_04.md](./CRYPTNODE_RECOVERY_04.md).
