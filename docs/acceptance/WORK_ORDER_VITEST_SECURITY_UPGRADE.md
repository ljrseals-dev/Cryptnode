# Work Order — Vitest Security Upgrade

**Target:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/vitest-security-upgrade-01`

## Evidence

The Dependency Audit and SBOM workflow resolved 47 packages and reported 6 vulnerabilities in the development-tool dependency tree. The npm audit JSON identified affected packages and advisories:

- `@vitest/mocker`: GHSA-82fw-gwwq-j7x9 and GHSA-qxg6-89mg-rqv8.
- `esbuild`: GHSA-67mh-4wv8-2f99.
- `tinypool`: GHSA-5gmw-xhrv-c9v3 and GHSA-85c8-ppgw-ccpr.
- `vite`: multiple advisories including GHSA-p4f5-76q4-ffq7.
- `vitest`: GHSA-5xrq-8626-4rwp and GHSA-82fw-gwwq-j7x9.

npm audit reported `vitest@5.1.2` as the available remediation candidate and marked it as a major-version update. This PR pins that candidate exactly so the CI compatibility and audit results can be evaluated without accepting a broad semver range.

## Scope

- Upgrade only the development dependency `vitest` to exact version `5.1.2`.
- Do not run `npm audit fix` or `npm audit fix --force`.
- Run build, typecheck, and the existing test suite.
- Run the dependency audit and compare advisory counts before and after.
- Retain the generated lockfile, audit JSON, and CycloneDX SBOM as CI evidence artifacts.
- **Acceptance result:** PASS. Cryptnode CI run `51487245100` passed build, typecheck, and tests. Dependency audit run `51487245016` passed with zero reported vulnerabilities across all severities. The exact Vitest version `5.1.2` is merged to main in commit `08341ee6d55985dd0d884e61f20e45b8f1db3e44`.

## Remaining reproducibility requirement

The current repository has no committed `package-lock.json`. The audit workflow generates a lockfile in CI and uploads it as an artifact. A reviewed lockfile still needs to be promoted into the repository before the dependency graph is fully reproducible.
