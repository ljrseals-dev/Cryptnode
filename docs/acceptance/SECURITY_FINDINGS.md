# Security Findings — Tooling Candidates

**Status:** DawChecker source review completed at A0-A3 depth; build, test, adversarial, adapter, and independent acceptance remain NOT RUN.

| ID | Repository | Severity | Description | Evidence | Status |
|---|---|---|---|---|---|
| DAW-SEC-001 | ljrseals-dev/DawChecker_Security | HIGH | Project explicitly states it is not a sandbox; enforcement depends on the caller honoring the decision. It cannot independently guarantee that denied operations do not execute. | README.md; harness/wrapper.py | OPEN — blocks enforcement-authority use |
| DAW-SEC-002 | ljrseals-dev/DawChecker_Security | MEDIUM | Approval key creation and storage lack demonstrated symlink-safe creation, exclusive creation, atomic replacement, and robust directory permission checks. | src/dawchecker_security/approvals/memory.py | OPEN |
| DAW-SEC-003 | ljrseals-dev/DawChecker_Security | MEDIUM | Receipt JSONL appends have no visible inter-process locking or atomic record strategy; malformed record recovery is not implemented in iter_recent. | src/dawchecker_security/receipts/store.py | OPEN |
| DAW-SEC-004 | ljrseals-dev/DawChecker_Security | MEDIUM | Policy loader checks only that the parsed object is a dict containing "rules"; it does not validate the rules list schema or decision enum. A missing API-supplied policy path silently leaves the built-in policy active. | src/dawchecker_security/policy/engine.py | OPEN |
| DAW-SEC-005 | ljrseals-dev/DawChecker_Security | MEDIUM | Agent/session/cwd values in ActionContext are caller-supplied; identity is not authenticated by this library. | src/dawchecker_security/core.py | OPEN |
| DAW-SEC-006 | ljrseals-dev/DawChecker_Security | INFO | Direct dependency constraints are lower bounds without a lockfile; transitive versions and SBOM are not established. | pyproject.toml | OPEN |

These are source-review findings, not confirmed exploit demonstrations. Severity is a preliminary engineering assessment and requires validation.

## Acceptance blockers

DawChecker may only be considered as an advisory decision engine until the host integration independently enforces BLOCK/ASK before side effects. It must not be described as a sandbox, endpoint security product, or authorization authority. A production adapter is blocked pending A4-A9 evidence and remediation/restriction review.

## Required follow-up

1. Validate policy schema and reject missing explicitly configured policy paths.
2. Harden approval key and store file creation against symlink/race attacks; use atomic writes and verify permissions.
3. Add safe receipt concurrency/corruption handling.
4. Bind identity to trusted host-supplied context rather than agent-provided claims.
5. Prove the Cryptnode host has a deny-before-execute boundary; test zero target side effects.
6. Generate a lock and SBOM; inspect upstream hol-guard provenance and dependency licenses.
