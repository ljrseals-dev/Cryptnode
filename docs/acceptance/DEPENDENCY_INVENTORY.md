# Dependency Inventory

**Status:** CI AUDIT EXECUTED — findings recorded in `WORK_ORDER_VITEST_SECURITY_UPGRADE.md`; remediation pending validation.

The initial package manifest declares TypeScript and Vitest as development dependencies. Exact resolved versions, transitive dependencies, vulnerability status, and license obligations are unknown until a lockfile is generated and reviewed.

Before release: generate and commit a lockfile; run dependency audit and capture raw output; generate CycloneDX or SPDX SBOM; review direct and transitive licenses; scan secrets and known vulnerabilities; record tool version and timestamp. A clean audit command is not proof that dependencies are secure.


## Latest CI audit evidence

Cryptnode Actions run #10 resolved 47 packages and reported 6 vulnerabilities: 3 moderate and 3 critical. See the audit workflow artifact for the full JSON, generated lockfile, and CycloneDX SBOM. A subsequent run printed advisory identities into the job log. The candidate remediation is the exact Vitest 5.1.2 upgrade; see the dedicated work order. No dependency remediation is considered complete until the post-upgrade audit passes.
