# Acceptance Work Order — Watchtower Pattern

**Work order ID:** CRYPTNODE-WATCHTOWER-01  
**Repository:** https://github.com/ljrseals-dev/watchtower-pattern  
**Pinned source SHA:** 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5  
**License observed:** MIT (tracked LICENSE inspected)  
**Status:** A0/A1 PARTIAL; A2/A3 STATIC REVIEW PARTIAL; executable validation and A4-A10 NOT RUN  
**Role:** Read-only detection signals and human-review workflow

## Architectural boundary

Watchtower explicitly describes itself as a detection-and-review system, not an enforcement system. Cryptnode may consume normalized Watchtower observations as advisory evidence. It must not convert Watchtower scores or tiers into authorization, blocking, deletion, quarantine, remediation, network contact, or automatic incident declarations.

Watchtower's human review remains a distinct source event. Cryptnode must preserve whether a finding was generated, reviewed, dismissed, or left open, including reviewer identity/rationale only where lawful and explicitly configured. A Watchtower finding is not proof that an attack succeeded.

## Observed repository facts (not execution results)

- README documents a Python CLI harness, SQLite findings store, baseline file, hash-chained audit log, and advisory response tiers.
- README documents no network calls/telemetry, no screen capture/keystroke logging, no automatic block/delete/report, and no contacting anyone.
- Source harness.py declares version 1.0.3 and imports Python standard-library modules in the inspected portion.
- README describes pattern-based input anomaly detection, file-integrity checks, auth-log parsing, MCP/DAW log scanning, CLAP inventory, WAV metadata inspection, and audio-call log analysis.
- CI workflow defines Python 3.10, 3.11, and 3.12 and runs three Python test scripts plus CLI help.
- Tracked LICENSE contains the MIT grant and 2025 Watchtower Contributors notice.
- These observations do not prove the tests pass, that all code is safe, or that every README claim is accurate.

## A0–A10 acceptance stages

| Stage | Required work | Status |
|---|---|---|
| A0 | Verify repository identity, default branch, exact source SHA, source files and history | PARTIAL — metadata/files fetched; independent checkout not run |
| A1 | Review MIT text, source headers, dependency/SBOM and attribution obligations | PARTIAL — LICENSE text inspected; dependency/SBOM review NOT RUN |
| A2 | Inspect complete harness, scanners, SQLite schema, CLI, adapters, docs and data flow | PARTIAL — core code statically inspected; complete docs/data-flow review outstanding |
| A3 | Review path traversal, symlinks, file races, parser bounds, log injection, database access, audit-chain semantics, purge/retention, privacy and CLI side effects | PARTIAL — seven static findings recorded; adversarial execution NOT RUN |
| A4 | Build/package or install in isolated offline environment | NOT RUN |
| A5 | Run all upstream tests on supported Python versions | NOT RUN |
| A6 | Add adversarial tests and independently execute them | NOT RUN |
| A7 | Define versioned JSON interchange contract; preserve raw finding and provenance | NOT RUN |
| A8 | Implement isolated read-only Cryptnode adapter and adapter contract tests | NOT RUN |
| A9 | Independent falsification of detection, audit-chain and zero-side-effect invariants | NOT RUN |
| A10 | Human approval for any production integration | NOT RUN |

## Required A2/A3 inspection

1. Read the full source, not only README snippets. Inventory every command and every filesystem/database write.
2. Confirm the actual behavior of scan, baseline, review, report, verify, purge, and permission checks.
3. Confirm the hash-chain canonicalization, concurrency behavior, tamper detection, and whether the log can be rewritten by the same local principal.
4. Test symlink handling, path traversal, file replacement races, oversized files/logs, malformed JSONL, malformed UTF-8, SQLite corruption, and permission failures.
5. Confirm whether purge removes audit evidence or only closed findings, and document retention implications.
6. Confirm no plugin loading, audio decoding, process control, screen capture, keylogging, network access, telemetry, automatic block/delete/report, or external contact occurs.
7. Treat pattern matches as heuristic signals. Measure false positives/false negatives; do not call pattern detection comprehensive prompt-injection protection.
8. Confirm no raw secrets, tokens, personal data, or full prompt contents leak into findings or audit records by default.

## Cryptnode adapter design

The adapter must be a separate process boundary or an equivalently isolated Python invocation with:
- exact pinned SHA verification;
- read-only source scope and temporary output directory;
- finite timeout, bounded input/output sizes, and explicit resource limits;
- no network access;
- no shell interpolation;
- strict JSON schema validation;
- stable mapping of Watchtower signal/rule IDs to Cryptnode evidence;
- preservation of original severity/score/tier, source path, tool version, timestamps, raw artifact hash, and limitations;
- an explicit advisoryOnly=true field;
- no permission to authorize or execute response actions.

The adapter must not import Watchtower into Cryptnode's Node.js process. Do not vendor the Python harness in this acceptance PR. Do not write an adapter until A0–A7 are approved. WT-STATIC-001 through WT-STATIC-005 must be remediated and adversarially tested; WT-STATIC-006 and WT-STATIC-007 must be fixed or explicitly accepted with documented restrictions.

## Required adversarial tests

- Crafted path traversal and symlink escape attempts.
- File changed between stat and hash/read; verify safe bounded behavior.
- Huge/deep directory trees and oversized logs.
- Malformed JSONL, invalid encodings, nested hostile values, and control characters.
- Audit-chain deletion, reordering, payload modification, and concurrent writers.
- SQLite lock/corruption and read-only filesystem.
- Purge retention boundary and audit retention behavior.
- Pattern evasion and benign-text false positives.
- A high Watchtower tier must not invoke any policy, subprocess, network, file-write, or remediation action in Cryptnode.
- Missing executable, timeout, nonzero exit, malformed output, and pin mismatch must produce UNKNOWN/ERROR, never CLEAN.
- Hash match must be labeled integrity-only, never truth or source authenticity.

## A2/A3 static review result

See `docs/acceptance/WATCHTOWER_STATIC_REVIEW.md`. Seven static findings were recorded: nested symlink scope escape, unbounded input/tree processing, local SQLite audit-chain rewrite limitations, unvalidated baseline JSON, silent malformed MCP JSONL drops, incomplete RF64 parsing, and output/privacy controls. These are static observations, not reproduced exploits.

## Acceptance decision

**Current decision: NOT ACCEPTED / BLOCKED pending remediation and execution evidence.** A0 identity and A1 tracked MIT license are partially inspected. A2/A3 are partial static reviews only. No source code has been copied, no adapter has been implemented, and no build/test/adversarial/CI execution has been performed.

Promotion requires A0–A9 evidence, an immutable pin, documented restrictions, independent falsification, and human A10 approval.
