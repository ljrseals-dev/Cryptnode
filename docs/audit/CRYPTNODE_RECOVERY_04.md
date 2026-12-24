# Cryptnode Recovery 04 — Authoritative Repository Reconciliation

**Ground truth inspected:** `main`  
**Baseline commit:** `6351f719a422239ba05abbc49e7e6a20b8dd1590`  
**Recovery branch:** `cryptnode/recovery-04-authoritative-matrix`  
**Inspection date:** 2026-12-24  
**Method:** GitHub repository tree, source files, pull-request metadata/diffs, and exact workflow job results.  
**Apple Cider model execution:** NOT RUN in this environment.  
**Local compilation/tests:** NOT RUN in this environment.

## 1. Executive finding

Cryptnode is not a fresh scaffold. The current main branch contains the Grok Foundation Completion 03 recovery, earlier Foundation Reconciliation 02 work, subsequent authorization and integration work, portable inference gateway work, and the merged CN-05 advisory normalizers.

The previous Foundation Completion 03 and Implementation Matrix 03 documents are historical snapshots. Their statements that live advisory adapters were planned are superseded by the merged CN-05 implementation. However, the current advisory module is a set of pure normalizers—not live feed acquisition or durable storage.

The initial REC-04 inspection found that `AuthorizationEngine` was not invoked by Watchtower or God Hand before subprocess creation. That gap is now being addressed on `cryptnode/rec-04a-mandatory-adapter-authorization` (base `27fa91bf27f0f8635f4d60a9f2b7acede17f3eb7`, code head `d8412d55a9ff571686fa6690b716f43ccce7e485`; exact-head CI runs `51528082494` (Node/Python), `51528082440` (Watchtower fixture), and `51528082517` (God Hand fixture) all passed. The branch adds exact operation/path/root binding, requires an approval reference and expiring policy assertion, moves temporary workspace creation behind authorization, and adds deny-before-spawn tests. PR #24 remains open pending merge. The supplied authorization object is still a host assertion: there is no authenticated approval authority or trusted policy registry in this milestone. OS isolation and durable audit remain separate work.

## 2. Verified repository state

| Item | Verified value |
|---|---|
| Repository | `ljrseals-dev/Cryptnode` |
| Default branch | `main` |
| Baseline | `6351f719a422239ba05abbc49e7e6a20b8dd1590` |
| CN-04 inference PR | #19, merged |
| CN-05 Apple Cider contract PR | #20, merged |
| CN-05 TypeScript baseline repair PR | #21, merged |
| CN-05 advisory normalizers PR | #22, merged |
| PR #22 merge commit | `6351f719a422239ba05abbc49e7e6a20b8dd1590` |
| PR #22 exact-head CI | run `51524450885`, both jobs passed |
| Open DawChecker tooling assessment | Present; decision BLOCKED, source-review only |

PR #22 exact-head workflow jobs:
- `node`: completed / success; reproducible install, typecheck, build, tests, dependency-audit step, and evidence artifact steps succeeded.
- `python-inference`: completed / success; compile and unittest steps succeeded.

This is GitHub Actions evidence. Local execution in this environment was NOT RUN. Apple Cider model-backed execution and independent falsification/attack-validation for CN-05 were NOT RUN.

## 3. Implementation matrix

Status legend: IMPLEMENTED — VERIFIED, IMPLEMENTED — NOT VERIFIED, PARTIAL, BLOCKED, PLANNED, REJECTED, SUPERSEDED.

| Capability | Current status | Source/evidence | Reconciliation / next action |
|---|---|---|---|
| TypeScript package and strict typecheck | IMPLEMENTED — VERIFIED (CI) | `package.json`, `tsconfig.json`, PR #21, run `51524450885` | Keep strict compiler settings; require exact-head CI for every change. |
| Reproducible npm installation | IMPLEMENTED — VERIFIED (CI) | `package-lock.json`, `.github/workflows/ci.yml` | CI uses `npm ci --ignore-scripts`; review lockfile registry/provenance separately. |
| Python inference gateway | IMPLEMENTED — VERIFIED (CI compile/tests) | `services/inference`, PR #19, run `51524450885` | Gateway forwards to an external compatible server; it is not a bundled model or verified model runtime. |
| Portable backend abstraction | PARTIAL | `docs/architecture/INFERENCE_PORTABILITY_01.md`, `services/inference` | Confirm actual backend adapters/capability negotiation; do not claim vLLM/llama.cpp/Ollama end-to-end compatibility without tests. |
| Evidence provenance interface and SHA-256 | IMPLEMENTED — VERIFIED (CI) | `src/evidence/provenance.ts`, evidence tests | Structural validation and byte integrity exist; neither establishes publisher authenticity or truth. |
| Durable append-only evidence store | PLANNED | No durable store found in inspected source tree | Implement immutable raw-byte persistence, metadata index, recovery, retention, and tamper-evident event log. |
| Conflict-preserving claim helper | PARTIAL | `src/intelligence/claims.ts` | Formal append-only resolution events and persistence remain absent. |
| Vulnerability domain models | IMPLEMENTED — NOT VERIFIED independently | `src/intelligence/models/records.ts` and tests | CI passes; add integration/cross-source validation before calling the domain complete. |
| Decision gate | IMPLEMENTED — NOT VERIFIED independently | `src/intelligence/decision-gate.ts` and tests | Wire into the complete evidence-to-assessment pipeline; preserve INSUFFICIENT_EVIDENCE. |
| NVD advisory normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | `src/intelligence/advisories.ts`, PR #22 | Pure normalizer only; no network acquisition or durable persistence. |
| OSV advisory normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Preserve source event assertions; no universal version-range evaluator. |
| CISA KEV normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | KEV membership is distinct from affected-version proof. |
| CVE JSON 5.x normalizer | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Preserve CNA claims; source publisher authenticity not verified. |
| Explicit vendor JSON mapping | IMPLEMENTED — VERIFIED (CI fixtures) | Same | Local schema mapping only; not a universal vendor-feed adapter. |
| Live threat-feed acquisition | PLANNED | Explicitly excluded by PR #22 | Add allow-listed HTTPS collectors, pagination, rate limits, timeout, response caps, cache and SSRF/redirect controls. |
| EPSS / GitHub Advisory / CWE adapters | PLANNED | Explicitly excluded by PR #22 | Add source-specific contracts and deterministic fixtures. |
| Watchtower pinned adapter | IMPLEMENTED — VERIFIED (fixture CI evidence); REC-04A gate verified by exact-head CI | `src/integrations/watchtower/index.ts` on REC-04A branch | Required authorization binding precedes temp workspace creation and child processes; CI passed on code head `d8412d55a9ff571686fa6690b716f43ccce7e485`. |
| God Hand monitor/replay adapter | IMPLEMENTED — VERIFIED (fixture CI evidence); REC-04A gate pending CI | `src/integrations/god-hand/index.ts` on REC-04A branch | Required authorization binding precedes temp workspace creation and child processes; CI pending. |
| Authorization engine | IMPLEMENTED — PARTIAL integration | `src/authorization/engine.ts`, new `adapter-gate.ts` | Adapter gate records DENY before side effects; host assertion is not authenticated and audit remains in-memory. |
| Authorization before Watchtower spawn | IMPLEMENTED ON REC-04A BRANCH — CI VERIFIED | Required `authorization` and `workspaceRoot`; exact binding via `adapter-gate.ts` | Require exact-head CI and independent security review; integrate trusted approval authority later. |
| Authorization before God Hand spawn | IMPLEMENTED ON REC-04A BRANCH — CI PENDING | Required `authorization` and `workspaceRoot`; exact binding includes checkout/config/replay/output | Require exact-head CI and independent security review; integrate trusted approval authority later. |
| OS-enforced worker isolation | BLOCKED / PLANNED | Documentation states application checks are not sandboxing | Implement a separately tested worker boundary with namespaces/seccomp/cgroups where supported; fail closed otherwise. |
| Static software supply-chain inventory | PLANNED | No complete SCA pipeline found | Read-only npm/Python manifests and lockfiles; no package execution/install. |
| Hostile font/document inspection | PLANNED | No bounded inspection worker found | Isolated, resource-limited parser workers; preserve original bytes; no macros/scripts execution. |
| Credential exposure correlation | PLANNED | No complete module found | Synthetic fixtures only; no reading/testing real credentials. |
| Human-approved intervention lifecycle | PARTIAL / PLANNED | Authorization types exist; no complete incident-response lifecycle | Implement proposal/approval/execute/verify with expiry, replay protection and audit records. |
| Expanded CI/SBOM | PARTIAL | `.github/workflows/ci.yml` | Node and Python jobs exist; CycloneDX generation and retained SBOM were not established in inspected current workflow. |
| Apple Cider work-order execution | NOT RUN | CN-05 contract documents local runner prerequisites | Do not mark autonomous execution complete until actual run/evidence store/dual review exist. |
| DawChecker tooling candidate | BLOCKED | Open tooling-acceptance assessment | Source review only; A4–A10 not run. No Cryptnode adapter authorized. |

## 4. Important source-level integration finding

The initial audit found that the Watchtower and God Hand request interfaces lacked mandatory authorization. REC-04A changes both request contracts to require an `AuthorizationRequest` and an existing `workspaceRoot`. Each run function now validates filesystem paths, evaluates the shared engine, checks exact operation/target/path/root equality, records the decision, and only then creates its temporary workspace or starts any child process. DENY throws before those side effects.

The shared authorization engine currently provides:
- default DENY for invalid/missing principal or policy;
- operation allow-list checks;
- policy expiry checks;
- application-level path containment;
- an in-memory audit log.

Limitations:
- the engine is not an OS sandbox;
- path containment does not follow symlinks and does not eliminate TOCTOU races;
- policy version is checked for presence, not against a trusted policy registry;
- the audit log is in-memory, not durable;
- authorization must bind the exact requested target paths and operation, not merely a caller-supplied scope label.

**REC-04A verification evidence:** exact-head CI passed on code head `d8412d55a9ff571686fa6690b716f43ccce7e485`: run `51528082494` passed Node/Python (53 Node tests); run `51528082440` passed the real pinned Watchtower fixture; run `51528082517` passed the pinned God Hand monitor replay. The new denial tests mock `spawn` and assert zero calls and no workspace creation for missing authorization. The adapter gate's audit is currently in-memory. The supplied authorization request is not an authenticated approval: a trusted authority/policy registry and durable audit are still required before treating this as a complete security boundary.

## 5. Corrected milestone ordering

1. REC-04A — mandatory authorization enforcement in Watchtower and God Hand (implementation branch open; exact-head CI passed; merge pending).
2. REC-04B — durable evidence store and formal conflict-resolution events.
3. REC-04C — advisory-to-software identity correlation and explicit version matching.
4. REC-04D — live source acquisition with strict network controls.
5. REC-04E — static software supply-chain inventory.
6. REC-04F — isolated font/document inspection.
7. REC-04G — credential exposure correlation using synthetic data only.
8. REC-04H — incident response and human-approved intervention.
9. REC-04I — LLM advisory integration and prompt-injection boundaries.
10. REC-04J — portable backend compatibility and offline acceptance.
11. REC-04K — expanded CI, SBOM, security review, and end-to-end replay.

Dependencies must be respected. Do not start downstream work while its prerequisite is red or unverified.

## 6. Acceptance and evidence rules

- Current `main` is ground truth; branch from the recorded baseline.
- One bounded integration objective per PR.
- Never force-push.
- No merge with red, missing, or stale CI.
- Record exact base/head SHAs and exact-head workflow run IDs.
- Distinguish source-level review from executed tests.
- No claim of OS isolation from application-level checks.
- No claim of live intelligence ingestion from pure normalizers.
- No claim of durable evidence from returned byte arrays or in-memory arrays.
- No claim of Apple Cider model execution without a recorded run.
- Independent `review_falsifier` and `review_attack_validator` PASS plus blind replay remain required for security-sensitive integration acceptance.

## 7. Explicit non-claims

This reconciliation does not claim Cryptnode is production-ready, that the inference gateway has a model installed, that advisory feeds are fetched live, that evidence is durably retained, that Watchtower/God Hand are sandboxed, or that the AuthorizationEngine currently gates their process launches.

The current repository has meaningful working components. The remaining work is integration and verification, not another foundation rewrite.
