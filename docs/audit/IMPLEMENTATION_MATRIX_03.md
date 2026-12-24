# Implementation Matrix 03

Status legend: IMPLEMENTED — VERIFIED | IMPLEMENTED — NOT VERIFIED | PARTIAL | BLOCKED | PLANNED | REJECTED

| # | Capability | Status | Evidence location | Notes |
|---|------------|--------|-------------------|-------|
| 1 | Reproducible lockfile + npm ci | PARTIAL | package-lock.json, .github/workflows/ci.yml | Lockfile committed; CI enforces; agent session build incomplete |
| 2 | Authorization host (default DENY) | IMPLEMENTED — NOT VERIFIED | src/authorization/*, tests/authorization/ | Tests written; not yet wired to adapters |
| 3 | OS-enforced worker isolation | BLOCKED | — | Requires host kernel features; fail-closed |
| 4 | Watchtower pin + adapter | PARTIAL | src/integrations/watchtower | Existing; auth not enforced on spawn path |
| 5 | God Hand pin + adapter | PARTIAL | src/integrations/god-hand | Existing; auth not enforced on spawn path |
| 6 | Typed vuln domain models | IMPLEMENTED — NOT VERIFIED | src/intelligence/models | 12 record types + validation |
| 7 | Real intelligence source adapters | PLANNED | — | Models only |
| 8 | Durable evidence layer | PARTIAL | src/evidence/provenance.ts | Types; no append-only store yet |
| 9 | Append-only conflict resolution | PARTIAL | src/intelligence/claims.ts | Preserve conflicts; no resolution events |
| 10 | INSUFFICIENT_EVIDENCE gate | IMPLEMENTED — NOT VERIFIED | src/intelligence/decision-gate.ts | Executable; tests present |
| 11 | SCA (CycloneDX/SPDX/Syft/Grype) | PLANNED | — | — |
| 12 | Adapter registry | PARTIAL | src/integrations/contracts | Contracts; no discovery registry |
| 13 | Offline-first operation | PLANNED | — | — |
| 14 | Adversarial security tests | PARTIAL | tests/authorization, tests/intelligence | Negative auth + decision tests |
| 15 | Documentation set _03 | PARTIAL | docs/audit/*_03.md (this set) | Core audit docs added |
| 16 | Expanded CI jobs | PARTIAL | ci.yml | Lockfile + artifacts; not full matrix |
