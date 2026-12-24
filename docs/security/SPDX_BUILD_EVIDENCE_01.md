# Cryptnode Software Inventory — Build Evidence

**Milestone 01:** npm lockfile SPDX inventory and strict dependency audit.  
**Milestone 02:** pinned Syft full-checkout CycloneDX inventory.  
**Status:** implementation candidate; GitHub Actions is the execution authority.

## Milestone 01 — npm SPDX

The Node CI job installs from the committed `package-lock.json` using `npm ci --ignore-scripts`, then runs typecheck, build, tests and `npm audit --audit-level=high`. Audit failures are not suppressed.

The separate npm inventory job emits SPDX JSON with `npm sbom --sbom-format=spdx`, validates the SPDX document version and non-empty package array, and records Node/npm versions, lockfile SHA-256, SBOM SHA-256 and package count.

## Milestone 02 — pinned Syft

The Syft job uses the immutable upstream release `anchore/syft v1.58.0` and the Linux AMD64 release archive. The SHA-256 is pinned to the digest published in the GitHub release asset metadata:

- Release: https://github.com/anchore/syft/releases/tag/v1.58.0
- Asset: `syft_1.58.0_linux_amd64.tar.gz`
- SHA-256: `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8`

CI downloads only that version, verifies the archive hash before extraction, runs Syft against the checkout, emits CycloneDX JSON, validates the BOM format and non-empty component list, and records scanner version, archive hash, component count and output hash.

This is a repository filesystem inventory, not a vulnerability scan. It does not prove that every runtime dependency, operating-system package, model, remote service or externally supplied binary is represented. The Linux AMD64 scanner bootstrap is CI-only; no runtime dependency is added to Cryptnode.

## Security and evidence boundaries

- npm audit is a registry-backed high-severity dependency audit. It is not an offline scan.
- Syft generates an SBOM; it does not determine that the inventory is vulnerability-free.
- No Grype vulnerability database is downloaded or trusted in this milestone.
- No vulnerability-free claim is permitted from these artifacts.
- A failed download, archive hash mismatch, malformed/empty SBOM or missing artifact fails the Syft job.
- The scanner archive hash is pinned; GitHub Actions action references remain on the repository's existing version-tag convention and should be SHA-pinned in a separate hardening change.

## Next milestone — offline Grype evaluation

Before enabling Grype as a CI gate, separately establish an immutable Grype release and binary hash, database schema/version, database build timestamp and hash, acquisition provenance, offline scan invocation, fixture-based detection tests, stale/missing database behavior, and explicit severity policy. The scan itself must run without network access. Missing, stale or hash-mismatched DB evidence must produce `INSUFFICIENT_EVIDENCE`, never a clean result.

## Reproduction

```sh
npm ci --ignore-scripts
npm sbom --sbom-format=spdx > cryptnode.spdx.json
npm audit --audit-level=high
```

The pinned Syft CI job is the canonical reproduction for the repository-wide CycloneDX inventory. It requires network access to download the release archive.

## Validation

Prior CI run for the preceding commit passed:
- Node typecheck, build, Vitest, strict npm audit and evidence upload.
- Python inference compile and unittest.
- npm SPDX generation and validation.

**NOT RUN by the authoring session:** local Syft execution, local CycloneDX schema validation, Grype scanning, offline database verification, or hardware/portable inference tests. The new Syft job must pass in GitHub Actions before this milestone is accepted.
