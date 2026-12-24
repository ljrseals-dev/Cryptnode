# CRYPTNODE-ACCEPTANCE-01-DAWCHECKER — Candidate Assessment

**Decision:** BLOCKED — source review only; not accepted as a production adapter.  
**Candidate:** https://github.com/ljrseals-dev/DawChecker_Security  
**Default branch:** main  
**Pinned source revision inspected:** `164e8540728639e27ea1e6274a12985674055000`  
**Cryptnode base:** `4c4a6aff2f7aa2d818a6c3af24519c5da4c83e6d`  
**Assessment branch:** `cryptnode/dawchecker-assessment-01`

## Scope and evidence inspected

Read at the pinned revision:
- `README.md`
- `LICENSE`
- `pyproject.toml`
- `src/dawchecker_security/__init__.py`
- `src/dawchecker_security/core.py`
- `src/dawchecker_security/policy/engine.py`
- `src/dawchecker_security/approvals/memory.py`
- `src/dawchecker_security/receipts/store.py`
- `src/dawchecker_security/cli.py`
- `src/dawchecker_security/harness/wrapper.py`
- `src/dawchecker_security/classifiers/mcp.py`
- `src/dawchecker_security/classifiers/file_access.py`
- `config/default_policy.yaml`
- `tests/test_engine.py`
- repository tree at the pinned commit

This is a source inspection. No files in DawChecker_Security were modified.

## A0–A10 results

| Gate | Result | Evidence / reason |
|---|---|---|
| A0 Repository identity | PASS | Public repository, default branch `main`, exact commit recorded above |
| A1 License/dependencies | PARTIAL | Apache-2.0 LICENSE and pyproject inspected; transitive license review, upstream hol-guard provenance review, lock, and SBOM NOT RUN |
| A2 Architecture | PASS | Core, policy, approvals, receipts, classifiers, CLI, and wrapper inspected |
| A3 Security boundaries | BLOCKED | Library explicitly says it is not a sandbox; host must enforce decisions. Additional findings below |
| A4 Build | NOT RUN | No Python runtime/build execution available in this workflow |
| A5 Existing tests | NOT RUN | One test module with 13 test functions inspected; pytest not executed |
| A6 Adversarial tests | NOT RUN | No adversarial execution performed |
| A7 Interface contract | NOT RUN | No Cryptnode adapter/interface compatibility test performed |
| A8 Adapter | NOT RUN | No adapter written or imported |
| A9 Independent falsification | NOT RUN | No independent verifier run |
| A10 Human approval | NOT RUN | No production approval requested or granted |

## Runtime and dependency facts

From `pyproject.toml`:
- Python requirement: `>=3.10`
- Build backend: Hatchling
- Runtime dependencies: `pyyaml>=6.0`, `click>=8.1`, `rich>=13.0`
- Development extras: pytest, pytest-cov, Ruff
- CLI entry points: `dawchecker-sec`, `daw-sec`
- No lockfile was present in the inspected repository tree.
- No GitHub Actions workflow files were present in the inspected repository tree.

The dependency declarations are lower bounds, not a reproducible environment. No build or test result is claimed.

## Architecture assessment

DawChecker evaluates an `ActionContext` through classifiers, the local `PolicyEngine`, and remembered approval memory. It may append a local JSONL receipt. The wrapper can prevent its wrapped callable from running when it receives BLOCK or ASK, but only when all side-effecting execution is actually routed through that wrapper.

The README explicitly states that DawChecker is not a sandbox and cannot guarantee enforcement when the host ignores the result. Therefore Cryptnode must not treat a returned ALLOW as an authorization token, or represent DawChecker as an independent enforcement boundary. At most, a future restricted integration may return an advisory decision to a separate Cryptnode-owned enforcement layer.

## Security findings

1. **DAW-SEC-001 — HIGH: enforcement is caller-dependent.** A caller can ignore BLOCK/ASK and execute anyway. DawChecker cannot independently prove zero side effects.
2. **DAW-SEC-002 — MEDIUM: approval storage hardening.** The key file is created with ordinary path operations and chmod attempted afterward; source review does not establish symlink-safe/exclusive creation, atomic replacement, or secure directory handling.
3. **DAW-SEC-003 — MEDIUM: receipt durability/concurrency.** JSONL appends have no visible inter-process lock or atomic record strategy; malformed-line recovery is not present in the recent-reader path.
4. **DAW-SEC-004 — MEDIUM: policy validation and configuration ambiguity.** The loader checks for a dictionary with a `rules` member but does not validate rule schema/decision enums. When a policy path is supplied through the Python API but does not exist, initialization leaves the built-in policy active instead of rejecting the missing explicit configuration. The CLI's Click path option does require existence.
5. **DAW-SEC-005 — MEDIUM: caller-supplied identity.** Agent/session/cwd context is supplied by the caller and is not authenticated by this library.
6. **DAW-SEC-006 — INFO: dependency reproducibility.** Lower-bound requirements without a lockfile; no SBOM or transitive dependency license inventory.

These are source-review findings, not demonstrated exploits. Severity is preliminary and requires validation.

## Permitted future integration boundary

If the blockers are remediated or explicitly accepted under a documented restriction, the only initially permissible role is **advisory policy evaluation**:
- read-only evaluation of a proposed action;
- no execution of the proposed action;
- no filesystem or network mutation by the adapter;
- no permission inheritance;
- Cryptnode's own policy/authorization layer remains authoritative;
- missing executable, invalid output, timeout, unknown decision, or policy error maps to DENY/INDETERMINATE, never ALLOW;
- preserve the raw DawChecker decision and receipt identifier as source evidence;
- do not infer that a policy ALLOW means the action is safe or authorized.

No adapter is promoted in this assessment.

## Required work before reconsideration

1. Run the documented install/build/test commands in a disposable Python 3.10+ environment and capture exact output.
2. Add schema validation and fail-closed handling for missing explicitly configured policy.
3. Harden approval key and receipt persistence; add symlink/race, atomicity, concurrency, and corruption tests.
4. Establish trusted host identity binding.
5. Prove deny-before-execute at the Cryptnode host boundary using a side-effect sentinel.
6. Generate a dependency lock and SBOM; complete upstream attribution review.
7. Run adversarial tests and an independent falsification pass.
8. Only then design a read-only advisory adapter and request A10 human approval.

## Honest execution status

- Source inspection: COMPLETED for the listed files at the pinned SHA.
- A0: PASS.
- A1: PARTIAL.
- A2: PASS.
- A3: BLOCKED.
- A4–A10: NOT RUN.
- Adapter implementation: NOT RUN.
- Build, pytest, Ruff, type checks, and CI: NOT RUN.
- No candidate acceptance or production authorization is claimed.
