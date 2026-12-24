# Acceptance Work Order — Watchtower Pattern in Cryptnode

**Work order:** CRYPTNODE-WATCHTOWER-INTEGRATION-01  
**Target:** `ljrseals-dev/Cryptnode`  
**Upstream:** `ljrseals-dev/watchtower-pattern`  
**Upstream pin:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Upstream version:** `1.0.3`  
**Role:** Advisory-only scanner process adapter

## Scope decision

Integrate the existing Watchtower implementation into Cryptnode without modifying the Watchtower repository. Watchtower output remains an advisory observation. Cryptnode preserves raw output and provenance; it does not treat scores or tiers as verified severity, proof of compromise, authorization, or a response command.

## Implementation

- TypeScript adapter at `src/integrations/watchtower/index.ts`.
- Eight explicit upstream scan modes.
- Exact Git commit and clean-tree preflight checks.
- Process execution with `shell: false`, isolated temporary HOME, timeout, and output-byte cap.
- Input descriptor and raw stdout SHA-256 values.
- Producer identity, execution ID, timestamps, exit status, and limitations.
- Unit tests for immutable pin identity, argument construction, path-with-spaces handling, shell-metacharacter handling, and empty paths.
- Integration documentation and public export.

## Acceptance boundaries

1. A pinned clean checkout is mandatory. The adapter does not download or install upstream code.
2. The operator must explicitly choose an approved scan mode and local target path.
3. The child process runs with a temporary home to isolate its default SQLite/baseline state.
4. `shell: false` prevents shell interpolation; it is not an OS sandbox.
5. This adapter does not enforce network denial, filesystem namespace isolation, CPU/memory limits, or process-level seccomp/container policy. Deployment must enforce these externally.
6. Captured CLI output is opaque source evidence. No machine-readable finding schema is claimed.
7. A completed process is not a clean bill of health. Errors, timeouts, output truncation, and pin mismatch remain non-success states.
8. No automated response action is exposed.

## Verification gates

| Gate | Required evidence | Status |
|---|---|---|
| W0 | Upstream identity, license, immutable source pin | STATICALLY RECORDED |
| W1 | Adapter implementation and public exports | WRITTEN — NOT COMPILED/RUN |
| W2 | TypeScript build and typecheck | NOT RUN |
| W3 | Adapter unit tests | WRITTEN — NOT RUN |
| W4 | Upstream test suite on Python 3.10–3.12 | NOT RUN |
| W5 | Offline sandbox execution against benign fixtures | NOT RUN |
| W6 | Timeout/output-limit/pin-mismatch/failed-executable tests | NOT RUN |
| W7 | Independent review and production deployment controls | NOT RUN |

## Decision

**INTEGRATION CODE WRITTEN — ACCEPTANCE PENDING.** The upstream Watchtower repository is unchanged. Do not claim production readiness until build, tests, sandbox execution, and independent review have evidence.