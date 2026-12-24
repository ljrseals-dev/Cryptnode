# WO-SEC-01 — Syft/Grype Offline SBOM and Vulnerability Evidence

**Target:** `ljrseals-dev/Cryptnode`  
**Base:** current `main` at work-order creation  
**Status:** proposed implementation work order; no implementation performed in this PR  
**Upstreams:** [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype), optionally [OSV-Scanner](https://github.com/google/osv-scanner)

## Audit findings

- Current README states main CI build/typecheck and 18 Vitest tests passed on Node 22.24.0/npm 10.9.9 (run 51506673224), but a current-main retained CycloneDX SBOM and separate npm audit evidence have not been established.
- `package.json` declares Node >=22, TypeScript and Vitest. The current audit script is `npm audit --omit=dev || true`, which suppresses a failing exit status and is not an enforceable security gate.
- Existing architecture is evidence-first and default-deny. Do not run scanners against arbitrary external paths or trigger network access during runtime.
- Cryptnode's current README lists outstanding authorization wiring, live source adapters, durable evidence and broader adversarial testing. This work order must not imply those are solved.

## Objective

Produce reproducible CycloneDX and SPDX SBOMs for the Cryptnode checkout, scan the resulting SBOM using a pinned Grype binary and a separately pinned vulnerability database snapshot, and retain the raw scanner outputs plus provenance as CI artifacts.

## Scope

1. Add a locked tool manifest for Syft, Grype and (optional later) OSV-Scanner: release version, immutable release URL, SHA-256, upstream commit/tag, license and provenance evidence.
2. Generate CycloneDX JSON and SPDX JSON from the checked-out repository.
3. Verify generated files are non-empty, parseable and contain package metadata; record SHA-256.
4. Run Grype against the SBOM using an explicit database cache path and a pinned DB artifact/version. Runtime scan must be able to run with network disabled.
5. Retain raw SBOM, scanner JSON, scanner table output, tool versions, DB metadata, command exit status and hashes.
6. Add fixture tests for clean, vulnerable, unknown and stale-database cases. Unknown/stale DB must produce `INSUFFICIENT_EVIDENCE`, not a clean bill of health.
7. Replace the swallowed audit exit behavior with a truthful CI policy. If a network-fed npm audit is retained, label it as a separate networked job and preserve nonzero status; it must not replace offline scanning.
8. Add a documented offline operator command and a deterministic fixture-only CI job.

## Non-goals

- No auto-remediation, dependency updates or package replacement.
- No live network intelligence adapters.
- No telemetry or scanner uploads.
- No broad filesystem scan, container scan or scan of user-supplied arbitrary paths.
- No claim that SBOM generation proves source safety or absence of vulnerabilities.

## Security and offline requirements

- Default network policy: deny. Only a clearly separated tool/database acquisition job may access approved upstream release endpoints.
- Verify pinned SHA-256 before executing downloaded binaries or database bundles.
- Do not use `curl | sh`, floating tags, `latest`, unpinned actions, or unverified release artifacts.
- Store tool versions, hashes, source URL, release/tag, database build timestamp and freshness deadline in evidence.
- Treat SBOM and vulnerability DB content as untrusted input; validate schema and provenance.
- Scanner execution must be bounded and read-only with a fixed repository working directory.
- Findings remain advisory evidence. No automatic policy conclusion from a single scanner.

## Acceptance criteria

- [ ] Syft and Grype release artifacts are pinned by version, immutable source and verified SHA-256.
- [ ] CycloneDX and SPDX outputs are generated deterministically for the same lockfile/checkout (document known nondeterminism).
- [ ] SBOM schema validation passes.
- [ ] Grype fixture scan works with network disabled and a pinned DB snapshot.
- [ ] Missing, stale, hash-mismatched or unsupported DB yields explicit `INSUFFICIENT_EVIDENCE`.
- [ ] Vulnerability fixture is detected; clean fixture is not reported as vulnerable.
- [ ] Scanner nonzero exits are preserved; no `|| true` on security gates.
- [ ] CI retains SBOM, scan JSON, tool/database provenance and hashes.
- [ ] Existing Node 22 build, typecheck and Vitest tests remain green.
- [ ] Documentation states that no OS sandbox is provided by this workflow.

## Required evidence in the implementation PR

Record base/head SHA, tool release/commit and SHA-256, database version/hash/freshness, SBOM hashes, scanner output, exact commands, CI run IDs and all test results. Any test not run must say `NOT RUN`. Do not merge with missing or failing required CI.

## Source evidence

- Syft generates SBOMs in CycloneDX and SPDX formats: https://github.com/anchore/syft
- Grype scans SBOMs and filesystems; it can scan offline when the vulnerability DB has already been acquired: https://github.com/anchore/grype and https://anchore.com/grype/
- Deprecated `anchore/anchore` is archived; do not use it: https://github.com/anchore/anchore/
- Cryptnode baseline files inspected: `README.md`, `package.json`, `docs/audit/FOUNDATION_COMPLETION_03.md`.

**Audit disposition:** approved to prototype as an isolated, evidence-producing toolchain; not yet approved as a runtime dependency or release gate until the acceptance criteria pass.
