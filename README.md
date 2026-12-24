# CRYPTNODE

**Connected Intelligence. Verified Evidence. Defensive Security.**

Cryptnode is an evidence-first cybersecurity intelligence library. It preserves source claims and provenance separately from normalized assessments. A hash establishes byte integrity, not factual truth.

## Principles

- Preserve original source records separately from normalized intelligence.
- Treat documents, API responses, tool output, and model output as untrusted data.
- Deny by default; explicit asset authorization is required before any external execution.
- Preserve conflicting source assessments; never silently choose a winner.
- Keep model-generated conclusions distinguishable from source records.
- Never claim a build, scan, test, or verification ran without evidence.

## Current implementation

- `src/evidence` — evidence provenance interface, SHA-256 helper, and structural runtime validation.
- `src/intelligence` — minimal generic claim interface and conflict-preserving filter (not a full vulnerability database).
- `src/integrations/contracts` — adapter contract and policy interfaces.
- `src/integrations/watchtower` — pinned Watchtower advisory scanner adapter.
- `src/integrations/god-hand` — pinned replay/monitor-only forensic adapter.
- `tests` — Vitest coverage for evidence validation, claim filtering, and adapter contracts.
- `docs/audit`, `docs/acceptance`, `docs/integrations` — audit, acceptance, and integration evidence.

## Verified integration boundaries

### Watchtower Pattern

[ljrseals-dev/watchtower-pattern](https://github.com/ljrseals-dev/watchtower-pattern), pinned at `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`. The adapter checks the exact clean checkout, invokes the CLI without a shell, applies explicit allowed-root/path preflight and application-level file/byte/depth/time/output limits, preserves raw stdout and its digest, and returns advisory-only findings.

The synthetic positive/negative fixture was accepted in GitHub Actions. The adapter is **not** an OS sandbox; path preflight has TOCTOU limitations, and the shared adapter policy interface is not yet invoked by this adapter. Do not interpret an allowed root as proof of asset-owner authorization.

### God Hand

[ljrseals-dev/God-Hand](https://github.com/ljrseals-dev/God-Hand), pinned at `d6e97b49d0d0614504786aa172e3703694b6af9d`. Cryptnode invokes replay source in monitor mode, checks allowed paths and the clean pinned checkout, verifies the resulting forensic hash chain, and hashes the resulting bytes. The synthetic replay fixture passed in GitHub Actions.

Live eBPF activation and autonomous containment are not enabled. The forensic chain is not a digital signature. This adapter is also not an OS sandbox, and it does not yet invoke the shared adapter policy interface.

## Build evidence and limitations

Current `main` CI run [51506673224](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51506673224) used Node 22.24.0 and npm 10.9.9. The build, typecheck, and 18 Vitest tests passed.

**Reproducible installation is not yet accepted:** no committed `package-lock.json` exists, and current CI uses `npm install`, not `npm ci`. A separate current-main `npm audit` and retained CycloneDX SBOM have not been established. Local execution for this audit was NOT RUN. See [Build Acceptance 02](docs/audit/BUILD_ACCEPTANCE_02.md), [Implementation Matrix 02](docs/audit/IMPLEMENTATION_MATRIX_02.md), and [Foundation Reconciliation 02](docs/audit/FOUNDATION_RECONCILIATION_02.md).

## Not yet implemented

Dedicated CVE/CWE/CVSS/KEV/EPSS/vendor-advisory/software-identity schemas and ingestion, durable evidence storage, append-only conflict resolution, a decision-level `INSUFFICIENT_EVIDENCE` gate, a mandatory adapter policy host, OS-enforced worker isolation, and offline snapshots remain planned or blocked. Cryptnode is not production-ready.

## Security posture

No implicit network access, autonomous remediation, deletion, quarantine, containment, credential harvesting, or unauthorized penetration testing is part of the verified integration boundary. External tool output remains untrusted. Application-level path checks are not a complete sandbox.

## License

MIT. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md). Preserve all third-party notices and upstream pins.
