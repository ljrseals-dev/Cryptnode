# Build Acceptance 02

**Baseline:** `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`  
**Runtime target:** Node.js 22  
**Current disposition:** CI build passes; reproducible install is BLOCKED.

## Dependency facts

- `.nvmrc`: `22`.
- `package.json` engine: `>=22.0.0`.
- CI observed Node: `v22.24.0`; npm: `10.9.9`.
- Runtime dependencies: none declared.
- Development dependencies: TypeScript `^5.7.3`, Vitest `5.1.2`, `@types/node` `^22.10.2`.
- No committed `package-lock.json` exists at the audited main SHA.

## Required commands

| Command | Result | Evidence |
|---|---|---|
| `npm ci` | NOT RUN — BLOCKED | No committed lockfile; do not generate or claim one in audit documentation |
| `npm run typecheck` | PASS in CI; local NOT RUN | Main Actions run 51506673224, step 6 |
| `npm run build` | PASS in CI; local NOT RUN | Main Actions run 51506673224, step 5 |
| `npm test` | PASS in CI; local NOT RUN | Main Actions run 51506673224, step 7 |
| `npm audit` | NOT RUN as a separate current-main command | Install step reports its automatic audit only |
| `npm sbom --sbom-format=cyclonedx` | NOT RUN for current main in this audit | Prior dependency workflow is not current-main SBOM evidence |

## Main CI execution record

Run: [51506673224](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51506673224)  
Commit: `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`  
Job: `node`  
Node/npm: `v22.24.0` / `10.9.9`

Observed command sequence and result:

1. `npm install --ignore-scripts` — success; “added 38 packages, and audited 39 packages”; “found 0 vulnerabilities”.
2. `npm run build` — success; `tsc -p tsconfig.json`.
3. `npm run typecheck` — success; `tsc --noEmit -p tsconfig.json`.
4. `npm test` — success; Vitest 5.1.2; 4 files passed, 18 tests passed.

The workflow emits a Node deprecation warning for `punycode`. GitHub also emitted a runner warning that `actions/checkout@v4` and `actions/setup-node@v4` target Node 20 and are being forced to Node 24. Warnings are recorded, not suppressed.

## Why this is not reproducible acceptance

The main CI workflow uses `npm install --ignore-scripts`. The dependency workflow runs `npm install --package-lock-only` during CI before `npm ci`. That means the lockfile is generated during the workflow and is not a reviewed, committed input to the baseline build.

Do not change CI to `npm ci` until a reviewed lockfile is committed. The correct follow-up is:

1. Resolve and inspect the dependency graph in a controlled Node 22 environment.
2. Commit `package-lock.json` and review its registry URLs, integrity fields, transitive packages, lifecycle scripts, and licenses.
3. Change all CI jobs to `npm ci` with scripts disabled where appropriate.
4. Run `npm audit` separately and preserve its full JSON report and exit code.
5. Generate CycloneDX SBOM from that exact installed lockfile and retain it as a workflow artifact.
6. Verify the artifact is associated with the exact commit SHA and record its digest and retention period.

## Acceptance gate

The gate remains FAIL until the committed lockfile, `npm ci`, explicit audit, SBOM retention, and security test gates are evidenced on the proposed PR head. The current main CI pass is a useful build baseline, not a substitute.
