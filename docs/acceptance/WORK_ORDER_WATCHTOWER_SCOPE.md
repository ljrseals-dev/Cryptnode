# Work Order — Watchtower Structured Evidence and Scope

**Target:** `ljrseals-dev/Cryptnode`  
**Upstream:** `ljrseals-dev/watchtower-pattern`  
**Pinned upstream commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Implementation branch:** `cryptnode/watchtower-scope-guard-03b`

## Milestone 2 — Structured evidence ingestion

- Pass the Watchtower database path as a global CLI option before `scan`.
- Keep the per-execution SQLite database under a temporary home.
- Export stored findings and signal records as JSON before cleanup.
- Validate required producer fields and preserve source score, tier, guidance, rule IDs, session IDs, and raw signal data.
- Preserve CLI stdout as a separate raw artifact.
- Label the mode/path digest as an input descriptor hash, not a target-content hash.

## Milestone 3 — Authorized scan scope

- Require explicit `allowedRoots`.
- Resolve target and roots to canonical filesystem paths.
- Reject targets outside all authorized roots.
- Reject symlinks and special filesystem objects in the scanned tree.
- Enforce a preflight budget of 10,000 files, 512 MiB aggregate regular-file size, and 32 directory levels.
- Require regular files for log/input modes and directories for music/CLAP tree modes.
- Document residual time-of-check/time-of-use race; use immutable snapshots or external OS sandboxing for untrusted concurrent filesystems.

## Verification

| Gate | Status |
|---|---|
| Upstream CLI syntax inspected against pinned source | STATIC REVIEWED |
| Structured findings export and schema mapping | CI PASS in PR #6 |
| Malformed output tests | CI PASS in PR #6 |
| Explicit roots and traversal preflight | WRITTEN — CI PENDING |
| TypeScript build and typecheck for scope guard | NOT YET VERIFIED |
| Vitest for scope guard | NOT YET VERIFIED |
| Benign fixture scan against real pinned checkout | NOT RUN |
| OS sandbox / network isolation | NOT RUN |
| Independent review | NOT RUN |

**Decision:** Structured evidence ingestion passed CI in PR #6. Scope guard code is proposed for review; no production acceptance or runtime sandbox claim is made.
