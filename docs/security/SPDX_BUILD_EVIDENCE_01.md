# SPDX Build Evidence — Milestone 01

**Status:** implementation candidate; CI execution required.  
**Scope:** lockfile-derived npm SPDX SBOM and strict high-severity npm audit.  
**Explicit limitation:** this milestone does not yet install Syft or Grype and does not claim an offline vulnerability scan.

## Workflow behavior

The Cryptnode Node CI job uses the committed `package-lock.json` and `npm ci --ignore-scripts`. It then runs typecheck, build and tests. The dependency audit now runs as `npm audit --audit-level=high` without swallowing the exit status. A high-severity finding therefore fails the job and must be triaged rather than silently passed.

A separate `software-inventory` job:

1. Uses Node 22 and installs from the lockfile with lifecycle scripts disabled.
2. Generates an SPDX JSON inventory using npm's built-in `npm sbom --sbom-format=spdx`.
3. Parses the JSON and checks the SPDX document version and package array.
4. Records Node/npm versions, the lockfile SHA-256, SBOM SHA-256, and package count.
5. Uploads the SPDX document and evidence manifest as a CI artifact.

The inventory is generated from the committed npm dependency graph. It does not inventory arbitrary system packages, Python dependencies, external tools, model files, or the full Git checkout.

## Reproduction

```sh
node --version
npm --version
npm ci --ignore-scripts
npm sbom --sbom-format=spdx > cryptnode.spdx.json
node -e 'const s=JSON.parse(require("node:fs").readFileSync("cryptnode.spdx.json","utf8")); if(!s.spdxVersion || !Array.isArray(s.packages)) process.exit(1); console.log({spdxVersion:s.spdxVersion,packages:s.packages.length})'
sha256sum package-lock.json cryptnode.spdx.json
npm audit --audit-level=high
```

The npm install and audit commands require registry access in this workflow. This milestone is therefore **not an offline build**. Runtime Cryptnode behavior remains unchanged.

## Evidence and failure policy

- A malformed or empty SBOM fails the inventory job.
- A high-severity npm audit finding fails the Node CI job.
- Missing CI evidence is not a pass.
- Scanner and database acquisition must be handled in a later pinned Syft/Grype milestone.
- Do not claim vulnerability-free status from an SBOM or a single audit result.

## Next milestone: pinned Syft + Grype

Before introducing Syft/Grype, record immutable upstream release/commit, binary SHA-256, license/notice inventory, vulnerability database version/hash/build timestamp, and offline fixture results. The scanner must consume a verified local database without network access during the scan. Missing, stale or hash-mismatched DB must yield `INSUFFICIENT_EVIDENCE`.

## Validation status

**NOT RUN by the authoring session:** npm install, SBOM generation, schema validation, npm audit, TypeScript build, Vitest, Python inference tests. GitHub Actions must provide the execution evidence.
