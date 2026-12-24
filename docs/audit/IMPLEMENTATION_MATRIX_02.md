# Implementation Matrix 02

**Baseline:** `main` @ `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`

Statuses are evidence classifications, not roadmap promises. A passing test for a helper does not establish an end-to-end security control.

| Capability | Status | Evidence / limitation |
|---|---|---|
| TypeScript package scaffold | IMPLEMENTED — VERIFIED | Package manifest, exports, Node >=22, current-main CI build and typecheck |
| MIT license and notices | IMPLEMENTED — VERIFIED | Root `LICENSE`, `NOTICE.md`; preserved |
| Evidence record interface | IMPLEMENTED — NOT VERIFIED | `src/evidence/provenance.ts`; no durable evidence store |
| SHA-256 byte-integrity helper | IMPLEMENTED — VERIFIED | Unit test confirms matching and changed bytes; integrity is not truth |
| Runtime evidence validation | IMPLEMENTED — VERIFIED | PR #17 source and 6 provenance tests; structural validation only |
| Strict ISO-8601/RFC3339 timestamp validation | PARTIAL | Uses `Date.parse`; parseability is weaker than strict grammar |
| Authenticated source identity | PARTIAL | Requires non-empty `sourceOrganization`; no signature or identity proof |
| HTTP/HTTPS URL restriction | IMPLEMENTED — VERIFIED | Validator rejects other schemes and embedded URL credentials |
| Confidence bounds | IMPLEMENTED — VERIFIED | Finite numeric range 0..1 |
| Generic claim preservation | IMPLEMENTED — VERIFIED | Helper filters and preserves all matching claims; one test |
| Durable claim store / conflict history | PLANNED | No persistence or append-only resolution history |
| CVE record model | PLANNED | No dedicated CVE schema |
| CWE classification model | PLANNED | Only related-CWE string references |
| CVSS assessment model | PARTIAL | Generic `cvss-vector` claim kind; no validated CVSS structure |
| CISA KEV ingestion | PLANNED | No ingestion client or record model |
| EPSS observations | PLANNED | No probability/time-series model |
| Vendor advisory ingestion | PLANNED | Evidence can reference a URL; no source adapters |
| Software identity / SBOM correlation | PLANNED | No package identity or dependency graph model |
| Explicit `INSUFFICIENT_EVIDENCE` outcome | PLANNED | Verification-state string is not a decision/result gate |
| Watchtower pinned source identity | IMPLEMENTED — VERIFIED | Exact pin is present in adapter and fixture workflow; upstream commit resolves |
| Watchtower adapter invocation | IMPLEMENTED — VERIFIED | Spawn path exists; positive/negative fixture workflow recorded successful |
| Watchtower scan authorization | PARTIAL | Explicit allowed roots and path checks; declared policy contract is not invoked |
| Watchtower traversal/symlink preflight | IMPLEMENTED — NOT VERIFIED | Source has canonical path, symlink and special-file rejection; adversarial runtime race tests absent |
| Watchtower resource limits | PARTIAL | File/byte/depth, timeout and output bounds; no OS CPU/memory/process/disk quota |
| Watchtower raw output/hash | IMPLEMENTED — VERIFIED | stdout retained and SHA-256 hashed; descriptor hash is not target-byte hash |
| Watchtower advisory-only behavior | IMPLEMENTED — VERIFIED | Typed advisory result; no enforcement actions in adapter |
| God Hand exact pin | IMPLEMENTED — VERIFIED | Adapter and workflow pin match upstream commit |
| God Hand replay/monitor mode | IMPLEMENTED — VERIFIED | Adapter forces replay + monitor; fixture workflow successful |
| God Hand forensic chain check | IMPLEMENTED — VERIFIED | Adapter invokes upstream verify and requires “chain intact”; fixture result recorded |
| God Hand live eBPF | REJECTED | Not exposed or enabled by Cryptnode integration |
| God Hand autonomous containment | REJECTED | No containment action is invoked or exposed |
| OS-enforced subprocess isolation | BLOCKED | External worker/container isolation not supplied by adapters |
| Shared mandatory adapter policy host | BLOCKED | Contract types exist; invocation path does not call policy |
| Deterministic dependency install | BLOCKED | No committed package-lock; current CI uses npm install |
| Node 22 build/typecheck/test | IMPLEMENTED — VERIFIED | Main Actions run 51506673224; 18 tests pass |
| Separate current-main npm audit | BLOCKED | Not evidenced on current main; install-time audit only |
| CycloneDX SBOM retained for current main | BLOCKED | Workflow exists; current-main artifact not established |
| Dashboard / REST / MCP | PLANNED | No implementation in audited tree |
| Offline snapshots | PLANNED | No snapshot store or acquisition pipeline |

## Evidence interpretation

- **IMPLEMENTED — VERIFIED:** source plus a relevant execution/test artifact supports the stated narrow capability.
- **IMPLEMENTED — NOT VERIFIED:** source exists, but no relevant execution evidence was found.
- **PARTIAL:** a subset exists, or an important security property is missing.
- **PLANNED:** no implementation found.
- **BLOCKED:** acceptance cannot proceed because a required prerequisite/control is absent.
- **REJECTED:** deliberately excluded from the current product boundary.

No status in this matrix implies production readiness.
