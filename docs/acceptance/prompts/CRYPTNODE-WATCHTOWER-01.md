# CRYPTNODE-WATCHTOWER-01 — Apple Cider Acceptance Prompt

**Target:** ljrseals-dev/Cryptnode  
**Candidate:** ljrseals-dev/watchtower-pattern  
**Pinned source SHA:** 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5  
**Work order:** docs/acceptance/WORK_ORDER_WATCHTOWER_PATTERN.md  
**Execution mode:** evidence-first; autonomous through A9; human approval at A10

## Mission

Independently evaluate Watchtower Pattern as a read-only detection and human-review source for Cryptnode. Do not copy its source, create a production adapter, or add a runtime dependency until the required acceptance gates pass.

## Prompt 1 — Phase A0/A1: Identity and legal review

Verify the exact repository, default branch, pinned SHA, complete tracked LICENSE, file headers, history, dependencies, and transitive license obligations. Confirm the checked-out tree matches 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5. Preserve the MIT notice if any source or substantial portion is later copied. Produce a dependency inventory and SBOM. Mark unavailable evidence NOT RUN.

## Prompt 2 — Phase A2/A3: Architecture and threat review

Inspect the complete harness, all scanner modules, tests, CLI, database schema, configuration, and documentation. Map every read/write, subprocess, network, telemetry, plugin-load, audio-decode, and external-contact path. Review symlink handling, path traversal, file races, unbounded recursion, input size limits, parser robustness, SQLite permissions, audit-chain semantics, purge behavior, and retention.

Explicitly verify the project's stated constraints rather than accepting README claims. Treat its detection patterns as heuristic indicators, not comprehensive defenses. Determine whether its hash chain resists accidental modification only or also privileged local tampering. Record false-positive and false-negative limitations.

## Prompt 3 — Phase A4/A5: Build and existing tests

Use an isolated disposable environment with network disabled after dependencies are resolved. Run all documented tests under Python 3.10, 3.11, and 3.12, capture exact commands, tool versions, exit codes, stdout/stderr, and artifacts. Do not claim pass from CI YAML alone. Do not modify upstream Watchtower. Report each unavailable interpreter as NOT RUN.

## Prompt 4 — Phase A6/A7: Adversarial and interface tests

Test path traversal, symlink escape, file replacement races, oversized inputs, malformed JSONL, invalid encodings, hostile nested values, audit-chain deletion/reordering/modification, concurrent writers, SQLite lock/corruption, read-only filesystem, purge retention boundaries, benign false positives, and pattern evasion.

Define a versioned JSON interchange schema. Preserve raw source artifacts, original rule IDs, source score/tier, tool version, pinned commit, timestamps, content hashes, review state, and limitations. A failed, timed-out, missing, or malformed scanner must map to UNKNOWN/ERROR, never CLEAN.

## Prompt 5 — Phase A8/A9: Adapter and independent falsification

Only after A0–A7 pass, implement a separate-process read-only adapter. Enforce exact SHA pin, network isolation, no shell interpolation, finite timeout, input/output limits, strict schema validation, and zero write permissions beyond a disposable output directory. Require advisoryOnly=true on every normalized finding.

Prove a high/critical Watchtower tier cannot trigger a policy decision, subprocess, network request, file write, deletion, quarantine, or remediation. Prove missing executable, timeout, malformed output, and SHA mismatch cannot become a clean result. An independent verifier must reproduce the tests without sharing the adapter's decision logic.

## Phase A10 — Human gate

Do not merge or enable production integration until a human reviewer signs the acceptance record. Watchtower never authorizes, blocks, deletes, quarantines, reports, contacts third parties, or changes Cryptnode policy.

## Output

Update the work order and acceptance matrices with exact evidence. Report ACCEPTED, ACCEPTED WITH RESTRICTIONS, RESEARCH ONLY, REJECTED, BLOCKED, or NOT RUN. No invented test output, commits, CI, SBOM, or acceptance decisions. Keep main read-only; use a new branch; no force-push; no merge with missing or failing required CI.
