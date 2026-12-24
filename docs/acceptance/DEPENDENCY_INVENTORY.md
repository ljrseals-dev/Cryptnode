# Dependency Inventory

**Status:** POST-UPGRADE AUDIT PASS — Vitest 5.1.2; zero reported vulnerabilities in the audited dependency tree.

The initial package manifest declares TypeScript and Vitest as development dependencies. Exact resolved versions, transitive dependencies, vulnerability status, and license obligations are unknown until a lockfile is generated and reviewed.

Before release: generate and commit a lockfile; run dependency audit and capture raw output; generate CycloneDX or SPDX SBOM; review direct and transitive licenses; scan secrets and known vulnerabilities; record tool version and timestamp. A clean audit command is not proof that dependencies are secure.


## Latest CI audit evidence

Cryptnode Actions run #10 resolved 47 packages and reported 6 vulnerabilities: 3 moderate and 3 critical. See the audit workflow artifact for the full JSON, generated lockfile, and CycloneDX SBOM. A subsequent run printed advisory identities into the job log. The candidate remediation is the exact Vitest 5.1.2 upgrade; see the dedicated work order. No dependency remediation is considered complete until the post-upgrade audit passes.


## Post-upgrade verification

- Vitest is pinned to exact version `5.1.2`.
- GitHub Actions run `51487245016` completed successfully.
- npm audit reported `info=0, low=0, moderate=0, high=0, critical=0, total=0`.
- CycloneDX SBOM and generated `package-lock.json` are retained in the workflow artifact (artifact ID `17728575262`).
- The lockfile has not yet been committed to `main`; dependency installation is therefore not fully reproducible from the repository alone.
