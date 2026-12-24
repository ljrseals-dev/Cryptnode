# Integration Verification 02

**Baseline:** `main` @ `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`

## Watchtower Pattern

- Upstream: `ljrseals-dev/watchtower-pattern`.
- Required pin: `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`.
- GitHub commit lookup confirms the exact commit SHA exists.
- Cryptnode constant and workflow pin match.
- Adapter checks checkout HEAD and clean Git status before invocation.
- Uses `spawn` with `shell: false`; uses a temporary HOME/TMP and a private SQLite database.
- Explicit allowed roots, canonical path containment, symlink/special-file rejection, maximum 10,000 files, 512 MiB aggregate bytes, and depth 32 are implemented in source.
- Timeout and output-byte bounds are implemented.
- Raw stdout is retained and SHA-256 hashed; stderr is retained. The input descriptor hash is only mode + canonical path, not target content.
- Result is typed advisory-only; no remediation, blocking, quarantine, deletion, or third-party contact.
- Source documentation acknowledges TOCTOU risk and absence of OS isolation.
- Fixture workflow: [run 51487394913](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51487394913), recorded successful in the merged acceptance documentation. This was a synthetic positive/negative fixture, not a general security assessment.
- **Authorization finding:** the adapter does not invoke the declared `AdapterPolicy`; allowed-root path checks are not a substitute for asset-owner authorization.
- **Status:** IMPLEMENTED — VERIFIED for pinned invocation and synthetic fixture; PARTIAL for authorization and sandbox boundary.

## God Hand

- Upstream: `ljrseals-dev/God-Hand`.
- Required pin: `d6e97b49d0d0614504786aa172e3703694b6af9d`.
- GitHub commit lookup confirms the exact commit SHA exists.
- Cryptnode constant and workflow pin match.
- Adapter hard-codes `--source replay` and `--mode monitor`; does not invoke live eBPF or containment.
- Requires allowed roots for config, replay file, and forensic output parent; uses `spawn` with `shell: false`, temporary HOME/TMP, timeout and output bounds.
- Requires a new forensic output file and invokes upstream chain verification; hashes verified forensic bytes.
- Fixture workflow: [run 51489463256](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51489463256), recorded successful for the merged PR #16 head. Synthetic replay only.
- The hash chain is not a digital signature and does not prove truth. The adapter is not an OS sandbox.
- **Authorization finding:** no call to the shared `AdapterPolicy` is present; path allow-listing does not prove owner authorization.
- **Status:** IMPLEMENTED — VERIFIED for pinned replay/monitor fixture; PARTIAL for authorization and sandbox boundary. Live eBPF and autonomous containment are REJECTED for this integration.

## Evidence validation (PR #17)

- Source: `src/evidence/provenance.ts`.
- Test: `tests/evidence/provenance.test.ts`.
- PR #17 merged as `161a1f6b528a66b23b5bfac11fc5a82da92f5da2`.
- Validates object shape, required ID/source organization, HTTP/HTTPS absolute URL, URL credential rejection, parseable acquisition/publication dates, lowercase 64-hex SHA-256 digest shape, finite confidence in 0..1, enumerated license/retrieval/verification values, string arrays, and optional metadata string types.
- Six unit tests cover positive record, integrity, malformed top-level values, invalid digest/confidence, credentials/non-HTTP URL, and metadata/enumeration/date errors.
- Current-main CI run [51506673224](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51506673224) passes all 18 tests.
- **Limitations:** timestamps use `Date.parse`, not strict RFC3339; source identity is only a non-empty organization string; no signature verification or source/host binding; no explicit payload size/depth cap; no validation of CVE/CWE identifier semantics.
- **Status:** IMPLEMENTED — VERIFIED for structural checks covered by tests; PARTIAL for strict provenance/authenticity.

## CI and dependency evidence

- Current-main CI run [51506673224](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51506673224): success; build, typecheck, and 18 tests passed.
- God Hand fixture run [51489463256](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51489463256): success.
- Dependency audit/SBOM run [51489463393](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51489463393): success on PR #16 head, not current main. It generated a lockfile during CI; do not treat that as a committed baseline lockfile.
- Current-main `npm ci`, separate `npm audit`, and retained SBOM: NOT RUN / NOT ESTABLISHED.

## Overall

The source pins and narrow synthetic integration paths are verified to the extent described. Full owner authorization, OS isolation, current-main reproducible dependency installation, full adversarial tests, and intelligence-engine domain models remain blockers. No integration is declared production-ready.
