# CRYPTNODE-FOUNDATION-RECONCILIATION-02

**Audit target:** `ljrseals-dev/Cryptnode`  
**Ground truth:** `main`  
**Audited base SHA:** `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`  
**Audit branch:** `cryptnode/foundation-reconciliation-02`  
**Mode:** Evidence-first, offline-first, fail-closed  
**Audit date:** 2026-12-23 (repository/Actions API timestamps are UTC)

## Executive result

The repository has a TypeScript foundation, evidence validation, generic claim preservation, and two pinned defensive integrations. The current `main` CI run succeeds, and the Watchtower and God Hand synthetic integration workflows have recorded successful runs. This is not a reproducible-release or production-readiness acceptance.

The audit found material gaps that prevent final acceptance:

1. No committed `package-lock.json`; therefore `npm ci` cannot be the current install path.
2. The primary CI workflow runs `npm install --ignore-scripts`, which resolves dependencies rather than installing a committed exact lock.
3. The dependency/SBOM workflow creates a lockfile dynamically, and its trigger does not cover the current `main` state unless package/workflow paths change or it is manually dispatched.
4. The generic adapter policy contract is declared but neither Watchtower nor God Hand invokes it. Explicit allowed-root checks are useful path controls, not a complete owner authorization mechanism.
5. Neither adapter is an OS sandbox. The Watchtower implementation documents TOCTOU exposure; both require external OS isolation and quotas.
6. Intelligence coverage remains a small generic claim helper. CVE/CWE/CVSS/KEV/EPSS/vendor/software-identity records, durable evidence storage, conflict-resolution history, and an explicit `INSUFFICIENT_EVIDENCE` decision outcome are absent.
7. The evidence validator checks parseable dates, not a strict timestamp grammar; source organization is a required non-empty string, not an authenticated source identity.
8. Local execution in this authoring environment was NOT RUN. CI evidence is reported separately and is not represented as a local run.

## Baseline and repository inventory

- Default branch: `main`.
- Base commit: `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`.
- Main commit message: merge of PR #17, runtime evidence provenance validation.
- Parent commits: `ceb51ea35d419708efdc770aff953fa8fa9be980` and `2ed9aa64c8d09d0aa8c854158299e6970da93217`.
- License metadata: MIT. `LICENSE` and `NOTICE.md` remain present and are not modified by this change.
- Runtime language: TypeScript; `.nvmrc` is `22`; package engine is `>=22.0.0`.
- Root inventory: `.github/workflows/`, `docs/acceptance/`, `docs/audit/`, `docs/integrations/`, `src/evidence/`, `src/integrations/`, `src/intelligence/`, `tests/`, `README.md`, `package.json`, `tsconfig.json`, `LICENSE`, `NOTICE.md`.
- No `src/core/` directory and no root `package-lock.json` exist in the audited tree. README's `src/core` layout claim is stale.
- New branch was created from the exact audited base SHA; no main ref or existing branch was rewritten.

## Pull request history #1–#17

| PR | Result | Subject |
|---:|---|---|
| 1 | Merged | Foundation evidence model and tooling acceptance |
| 2 | OPEN, DRAFT | DawChecker source assessment |
| 3 | Merged | Watchtower static acceptance |
| 4 | Merged | Watchtower A2/A3 review |
| 5 | Merged | Pinned Watchtower adapter |
| 6 | Merged | Watchtower structured advisory ingestion |
| 7 | Closed, not merged | Watchtower scope iteration |
| 8 | Merged | Watchtower authorized-scope checks |
| 9 | Closed, not merged | Dependency audit/SBOM iteration |
| 10 | Closed, not merged | Watchtower fixture iteration |
| 11 | Merged | Vitest security upgrade and dependency audit workflow |
| 12 | Merged | Watchtower isolated fixture execution |
| 13 | Closed, not merged | Watchtower acceptance documentation iteration |
| 14 | Merged | Watchtower final advisory acceptance |
| 15 | Closed, not merged | God Hand integration iteration |
| 16 | Merged | God Hand monitor-only replay integration |
| 17 | Merged | Runtime evidence provenance validation |

Merged status is determined by GitHub's `merged_at` field, not the presence of a merge-like commit SHA on a closed PR. PR #2 remains independently open and was not folded into this reconciliation.

## Existing CI evidence

The current `main` commit has a completed successful GitHub Actions run:

- Cryptnode CI run: [51506673224](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51506673224).
- Head SHA: `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`.
- Environment: Node `v22.24.0`, npm `10.9.9`.
- Steps: `npm install --ignore-scripts`, `npm run build`, `npm run typecheck`, `npm test`; all steps succeeded.
- Vitest: 4 test files, 18 tests passed.
- npm install reported 0 vulnerabilities in its install-time audit.
- Warnings were emitted: deprecated `punycode`; GitHub Actions noted checkout/setup-node action runtimes moving from Node 20 to Node 24.

This establishes that the workflow executed successfully on the recorded commit. It does not establish `npm ci`, a committed lockfile, a separately executed `npm audit`, or a retained SBOM for this exact `main` commit.

## Build and release disposition

**Current status: PARTIAL — NOT REPRODUCIBLE.**

- `npm ci`: NOT RUN; blocked by absent committed lockfile.
- `npm run build`: CI PASS on current main; local NOT RUN.
- `npm run typecheck`: CI PASS on current main; local NOT RUN.
- `npm test`: CI PASS, 18/18 on current main; local NOT RUN.
- `npm audit`: separate current-main invocation NOT RUN. Install-time audit reported zero vulnerabilities.
- CycloneDX SBOM: a successful dependency workflow exists on PR #16; current-main retained artifact was not established in this audit.
- Dependency audit workflow is evidence-producing, but it resolves a lockfile during workflow execution instead of consuming a committed lockfile.

Do not manufacture a lockfile, dependency result, SBOM, or local test output. Establish and review the lockfile in a follow-up engineering change, then change CI to `npm ci`.

## Security conclusions

The adapters contain useful application-level scope and process controls. They do not implement an OS sandbox. Both integration functions can be called without consulting the declared `AdapterPolicy`; this is a critical integration-boundary gap. Until policy enforcement is wired into the invocation path, do not treat allowed-root validation as proof of asset-owner authorization.

Watchtower's own limitations identify the descriptor hash as mode plus canonical path, not target bytes, and identify filesystem TOCTOU risk. God Hand uses replay/monitor arguments and verifies its forensic chain, but the chain is not a signature and does not prove factual truth.

## Required next work

1. Commit and review an exact dependency lockfile; then make every CI install use `npm ci`.
2. Add a shared, mandatory policy gate to both adapter entry points; test missing, malformed, expired, and scope-mismatched authorization before subprocess creation.
3. Add OS-enforced worker isolation and resource limits outside the Node process.
4. Tighten timestamp grammar and source identity/provenance validation.
5. Add structured vulnerability records and an explicit `INSUFFICIENT_EVIDENCE` result.
6. Add conflict provenance and immutable resolution history; do not collapse competing claims.
7. Add adversarial tests for symlinks, race conditions, oversize targets, malformed output, replay-chain tampering, and missing authorization.
8. Generate and retain a CycloneDX SBOM from the exact lockfile used by CI.

## Rollback

This reconciliation is documentation-only. Rollback by reverting this branch's reconciliation commit or closing the draft PR. No upstream tool, existing branch, main commit, dependency, or retained evidence is changed.
