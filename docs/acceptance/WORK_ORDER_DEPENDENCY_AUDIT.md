# Work Order — Dependency Audit and SBOM

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/dependency-sbom-audit-01`

## Evidence motivating this work

Cryptnode CI run #8 installed 46 packages and reported **6 vulnerabilities: 3 moderate and 3 critical**. The installation output did not identify package names, advisory IDs, dependency paths, or fix availability. Therefore this is a confirmed aggregate warning, not yet an actionable vulnerability inventory.

The existing CI uses `npm install` without a committed lockfile. Exact transitive versions are consequently not recorded in the repository and may drift between runs.

## Required outputs

1. Resolve a package lockfile in CI without running package lifecycle scripts.
2. Install from that exact generated lockfile with `npm ci --ignore-scripts`.
3. Capture the full `npm audit --json` output and its exit status.
4. Generate a CycloneDX SBOM using npm's SBOM command.
5. Upload the lockfile, audit report, exit status, and SBOM as a workflow artifact.
6. Fail the audit gate when npm audit reports a vulnerability or cannot complete.

## Safety / remediation policy

- Do not run `npm audit fix --force`.
- Do not blindly upgrade dependencies or accept major-version changes.
- Map each advisory to the direct dependency, transitive path, affected range, patched range, and actual runtime/build exposure.
- Separate development-only packages from production dependencies.
- Preserve the original audit JSON and SBOM as evidence.
- Propose exact version changes only after impact review and regression tests.
- Do not call an SBOM a security attestation; it is an inventory snapshot.

## Verification

| Gate | Status |
|---|---|
| CI aggregate warning | CONFIRMED: 6 total (3 moderate, 3 critical) |
| Exact advisory identities | PENDING AUDIT ARTIFACT |
| Committed lockfile | NOT YET GENERATED / REVIEWED |
| CycloneDX SBOM | PENDING WORKFLOW |
| Dependency remediation | NOT STARTED |
