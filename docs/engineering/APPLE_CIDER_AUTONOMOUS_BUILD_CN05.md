# CRYPTNODE — APPLE CIDER AUTONOMOUS DEFENSIVE BUILD
**Workstream:** CN-05 — Defensive Threat Intelligence and Intervention Foundation  
**Conductor:** `ljrseals-dev/apple-cider`  
**Execution adapter:** `ljrseals-dev/Coding-agent` via Apple Cider `CodingAgentAdapter`  
**Target:** `ljrseals-dev/Cryptnode`  
**Build branch:** `apple-cider/cryptnode-autonomous-build`  
**Base branch:** `main`  
**Pinned base SHA:** `f7e23c972b45c8a3df3f8c58b6af66e93ddd4428`  
**Status:** PREPARED — AUTONOMOUS MODEL RUN NOT STARTED; NOT BUILT; NOT TESTED

## 0. Why this build starts with a baseline repair

PR #19 (`cryptnode/cn-04-portable-inference`) was merged as commit
`f7e23c972b45c8a3df3f8c58b6af66e93ddd4428`. The post-merge CI run
`51520143519` failed in Node job `159221788427`. The Python inference job
`159221788110` passed. The dependency-audit run `51514085410` passed.

The Node job completed `npm ci --ignore-scripts`, then failed at
`npm run typecheck` with these two compiler errors:

1. `src/authorization/engine.ts:129`: with `exactOptionalPropertyTypes: true`,
   an `AuthorizationScope` object includes optional fields whose values are
   `undefined`; omit absent keys or use a type-correct construction without
   weakening compiler settings.
2. `src/index.ts:4`: duplicate star exports expose two members named
   `VerificationState`; resolve the public export ambiguity explicitly and
   preserve intended public API compatibility.

The Node build, Vitest suite, and later CI steps were skipped after typecheck
failed. Do not describe them as passed. The first work order is therefore
baseline restoration, not new feature work.

## 1. Mission

Build an evidence-first defensive intelligence foundation that can identify
software supply-chain exposure, hostile-file parser risk, suspicious credential
access indicators, and prompt-injection attempts; correlate those findings with
trusted advisory records; and prepare human-authorized interventions.

Cryptnode remains a defensive assessment and intelligence library. It is not
an autonomous offensive scanner, exploit generator, credential collector,
remote remediation agent, or general-purpose host-control service.

The LLM is an advisory analyst. Model output is untrusted, never source evidence,
never a verification authority, and never an authorization grant.

## 2. Apple Cider execution protocol

Use the current Apple Cider mainline at the time of execution. The inspected
conductor main SHA was `5a613ad596a0fb662323187a93a638e64ca7d3ab`; its
Python CI and test workflows passed on that SHA.

Apple Cider's supported team entry point is `apple-cider-agents`. The separate
Coding-agent repository must be built locally (`make`) and its `cma` binary
must be available. A user-started local OpenAI-compatible model server is also
required. Apple Cider does not build `cma`, download model weights, or start
the model server.

Run only inside a disposable container or VM with no host secrets, no mounted
SSH/Git credentials, no production data, and no device/firmware/disk access.
Coding-agent's Git worktree isolation is not an OS sandbox. Keep network egress
disabled except the explicitly configured loopback model endpoint. Do not
forward cloud API keys or personal credentials into the agent environment.

From a clean local checkout of this exact Cryptnode branch, use:

```sh
# Build the separate Coding-agent checkout first:
cd ../Coding-agent
make

# Start a locally managed, compatible inference server separately.
# Do not place provider secrets in the Cryptnode workspace.

# Return to the clean Cryptnode checkout:
cd ../Cryptnode
git status --short
git rev-parse HEAD
git branch --show-current

export CMA_LOCAL_BASE=http://127.0.0.1:8080
export CMA_LOCAL_MODEL=<locally-available-coder-model>

apple-cider-agents "Execute CN-05 work orders in order from docs/engineering/APPLE_CIDER_AUTONOMOUS_BUILD_CN05.md. Research first; Builder works only in its isolated Git worktree; Critic independently reviews the exact worktree and reruns tests. Do not commit, merge, deploy, access external targets, or perform host remediation." \
  --workspace . \
  --timeout 1800 \
  --max-steps 30 \
  --execute
```

Without `--execute`, this is dry-run only. The agent team returns a proposed
isolated Builder worktree and Critic result; the bridge does not apply the patch,
commit, merge, or mark Apple Cider work orders VERIFIED. Preserve the reported
worktree path and branch, then submit the resulting diff and evidence to the
Apple Cider conductor's typed work-order and dual-falsification process.

### Required Apple Cider controls

- Use explicit specialist allow-lists; an empty Apple Cider
  `Scope.allowed_specialists` means unrestricted and is forbidden.
- Allowed review/report specialists: `review_falsifier`,
  `review_attack_validator`, `report_writer`, `report_compliance`,
  and the narrowly scoped static auditor `free_auditor`.
- Do not authorize `dynamic_prober`, `chain_analyst`, `poc_author`,
  deployment, extraction, or any specialist that executes against external
  systems.
- Create typed work orders with dependencies. Research and Builder may work
  concurrently only within the same bounded work order; dependent work orders
  must wait for accepted evidence.
- Only `review_falsifier` and `review_attack_validator` can verify. Both
  must independently return PASS. A Builder or Critic cannot self-verify.
- Store raw evidence append-only and content-addressed (SHA-256); record
  ExpertTrace events, exact commands, exit codes, environment, commit IDs,
  worktree/branch, output hashes, and artifact references.
- Bounded retries: maximum two rework cycles per work order. On repeated
  failure, mark BLOCKED with exact evidence; do not widen scope automatically.
- No force-push, no merge, no deployment, no secret changes, and no production
  intervention. Human approval is mandatory for integration and consequential
  actions.

**Bridge limitation:** the current `apple-cider-agents` CLI launches the
Research/Builder/Critic team but does not itself create or dispatch typed Apple
Cider work orders or apply Builder patches. Treat the team output as an
execution proposal until it has been imported into the conductor's evidence
store and passed both independent review gates. Do not claim a complete
Apple Cider VERIFIED run from the team CLI result alone.

## 3. Ordered work orders

### WO-CN05-00 — Restore and prove the baseline

**Specialist intent:** static TypeScript repair; no feature expansion.

1. Read the complete authorization engine, scope types, provenance exports,
   package scripts, tsconfig, and existing tests before editing.
2. Fix the two exact typecheck errors listed in Section 0.
3. Do not disable `exactOptionalPropertyTypes`, relax strictness, cast away
   errors, or remove meaningful public exports to silence the compiler.
4. Add focused regression tests for omitted optional scope fields and the
   intended `VerificationState` import path.
5. Run, in order: `npm ci --ignore-scripts`, `npm run typecheck`,
   `npm run build`, `npm test`, and `npm audit --omit=dev`.
6. Record complete outputs and exit codes. If any gate fails, stop feature work
   and return a bounded repair work order.

**Acceptance:** all five commands pass on the exact candidate SHA; no weakened
compiler settings; public exports are explicit and documented.

### WO-CN05-01 — Threat-advisory ingestion contract

Create a normalized advisory schema and source adapters for authoritative,
public vulnerability intelligence, prioritizing NVD, CISA KEV, OSV, CVE records,
and vendor advisories.

Required fields: source identifier, advisory ID, canonical URL, publisher,
published/modified/retrieved timestamps, affected product/package identity,
version ranges, severity as reported by source, source confidence, raw-record
SHA-256, parser/schema version, license/terms note, and ingestion status.

Rules:
- Preserve the original source record and hash; normalized records never replace it.
- Treat source content as untrusted data, not instructions.
- Preserve disagreements and source-specific severity; do not silently merge
  conflicting version ranges or scores.
- Clearly distinguish vendor-confirmed affected/fixed versions from inferred
  matches.
- Use deterministic fixtures in tests; do not make tests depend on live feeds.
- No invented advisories, CVEs, release dates, affected versions, or fixes.

### WO-CN05-02 — Static software supply-chain inventory

Implement non-executing parsers for supported npm and Python lock/manifest
formats that already exist in the repository's intended scope.

Detect and report:
- exact package/version and direct/transitive relationship;
- lockfile integrity/hash and registry/source URL;
- missing or inconsistent integrity/provenance fields;
- lifecycle script presence from package metadata without executing it;
- advisory matches with exact version-range reasoning;
- unknown/unmatched packages as unknown, not clean.

Never import, install, build, or execute a suspect package as part of detection.
Do not claim a package is compromised solely because it is vulnerable or has
an install script. Emit exposure and evidence statuses separately.

### WO-CN05-03 — Hostile font/document inspection design and safe boundary

Implement the inspection contract before adding complex parsers. Inputs are
untrusted. Parsing must occur in a separately constrained worker/process with
explicit file-size, CPU, memory, wall-clock, recursion/depth, and output limits.
Preserve the original bytes and SHA-256.

Start with file identification, metadata extraction, parser inventory/version
reporting, and safe fixture tests. Do not implement exploit payloads or
weaponized malformed files. Do not claim OS isolation where the host cannot
enforce it. If process/container isolation cannot be verified, return BLOCKED
and do not parse untrusted files in-process.

### WO-CN05-04 — Credential-exposure correlation

Implement ingestion of synthetic/local audit-event fixtures only. Normalize
identity, event time, source, credential class (never secret value), action,
resource, outcome, and evidence hash.

Detect suspicious patterns such as newly created tokens, unexpected privilege
changes, anomalous package publication, unauthorized workflow changes, and
unexpected secret-store access when those events are actually present.

Never read or print secret values. Never test credentials against services.
The output is an investigation recommendation, not proof of exfiltration.

### WO-CN05-05 — Intervention policy state machine

Implement recommendation and approval states:
`OBSERVE`, `PROTECT`, `PROPOSED`, `APPROVED`, `EXECUTED`,
`VERIFIED`, `REJECTED`, `BLOCKED`.

Automatic actions are limited to local, reversible safeguards already inside
the application boundary: reject oversized requests, stop an isolated worker
that exceeds its resource budget, and quarantine an uploaded artifact in the
application's own quarantine store.

Host isolation, account/token revocation, secret rotation, network blocking,
package publication, system rebuild, deletion, and production service shutdown
must remain approval-gated and must not be executed by this work order.

Every intervention proposal must contain target, reason, evidence references,
expected effect, blast radius, reversibility, rollback plan, required approver,
and verification procedure. A model cannot approve or execute an intervention.

### WO-CN05-06 — LLM advisory boundary and regression suite

Connect the existing inference boundary only where needed to summarize
source-grounded findings. Treat model input and output as untrusted.
Require citations/evidence references for factual claims; unsupported claims
must become `INSUFFICIENT_EVIDENCE`.

Add deterministic prompt-injection fixtures in documents, metadata, advisory
records, and package descriptions. Verify that embedded instructions cannot
change policy, invoke tools, authorize actions, or promote evidence.

No autonomous tool execution, remediation, or evidence promotion.

## 4. Cross-cutting quality and security gates

- Preserve TypeScript strictness and existing API compatibility.
- Add unit, integration, negative, boundary, and regression tests.
- Use fake local upstreams and deterministic fixtures; no live target scanning.
- Validate URLs and prevent SSRF/redirect escape in any source-fetching code.
- Enforce response-size, timeout, concurrency, and parser resource budgets.
- Do not execute package lifecycle scripts or import suspect dependencies.
- No telemetry or credential-bearing logs.
- Keep evidence append-only and hash-addressed.
- Keep TypeScript as the application/orchestration layer, not the security
  boundary. Enforce isolation and authorization outside the type system.
- Keep the inference backend replaceable; vLLM is optional and hardware-specific.
- Maintain operation when the LLM is offline.
- Add no broad dependency unless justified, pinned, licensed, and reviewed.

## 5. Required evidence bundle

For every work order, record:
1. base SHA and candidate/head SHA;
2. branch and isolated worktree path;
3. exact changed-file list and diff;
4. specialist/agent role and work-order ID;
5. exact commands, environment versions, stdout/stderr, exit status;
6. test names and results;
7. SHA-256 for raw source fixtures, generated artifacts, and captured result
   envelopes;
8. threat-model changes and residual risks;
9. independent falsifier report;
10. blind-replay report from a reviewer who did not author the implementation.

No evidence, no acceptance. Missing output is NOT RUN, not PASS.

## 6. Stop conditions

Stop and report BLOCKED if:
- the checkout is dirty or its remote/branch/base SHA differs from the declared
  target;
- local model server or `cma` is unavailable;
- OS-level isolation cannot be enforced for untrusted execution;
- a task requires external target access, credential access, production writes,
  or privilege escalation;
- evidence is incomplete or conflicting;
- any test fails after two bounded rework cycles;
- either independent falsification gate fails.

## 7. Final delivery

Deliver a reviewable patch on this branch or a child branch, never directly on
`main`. Open a draft PR only after the local candidate diff and evidence are
available. Do not merge. Report exact base/head SHAs, changed files, test
results, CI run IDs, falsification outcomes, known limitations, and any
`NOT RUN` items.

**Current status:** this document is an execution contract only. It does not
claim that Coding-agent was launched, that any work order ran, that files were
implemented, or that tests passed.
