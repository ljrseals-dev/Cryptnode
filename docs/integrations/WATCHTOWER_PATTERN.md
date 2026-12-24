# Watchtower Pattern — Integration Design

**Candidate:** ljrseals-dev/watchtower-pattern  
**Source pin:** 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5  
**Observed license:** MIT  
**Acceptance:** NOT RUN  
**Integration mode:** Proposed isolated, read-only adapter

## Responsibility

Watchtower contributes reviewable observations across browser-resident agents and desktop harnesses. Its documented surfaces include prompt-injection idioms, encoded payloads, control/bidirectional characters, file integrity, authentication logs, MCP tool-call logs, DAW/skill files, CLAP bundle inventory, WAV headers, and audio-call logs.

Cryptnode's role is to preserve and correlate these observations with other evidence. It must not reinterpret Watchtower's score as a verified incident or an authorization decision.

## Proposed data flow

1. Operator supplies an explicitly scoped local directory or bounded log artifact.
2. A sandboxed adapter invokes a pinned Watchtower build with network disabled and read-only input mounts.
3. Adapter captures bounded structured output and exit status.
4. Cryptnode validates schema, source identity, timestamps, size limits, and content hashes.
5. Cryptnode stores the original output separately from normalized observations.
6. The UI presents the result as an advisory signal with limitations and review state.

## Field mapping

| Watchtower concept | Cryptnode representation |
|---|---|
| Signal kind / rule ID | sourceRuleId |
| Finding score / advisory tier | sourceScore / sourceTier (not normalized to verified severity) |
| Source path / log reference | sourceLocator (redacted according to policy) |
| Tool version | producerVersion |
| Watchtower source SHA | producerCommit |
| Original JSON/text output | immutable source artifact |
| SHA-256 | content-integrity digest only |
| Reviewer, rationale, status | review event, with privacy and retention controls |
| Missing output / timeout / failure | UNKNOWN or ERROR, never CLEAN |

## Non-negotiable restrictions

- Advisory-only. No automatic block, delete, quarantine, report, remediation, or contact.
- No network access or telemetry for the adapter.
- No screen capture or keystroke logging.
- No scoring of writing style, typos, or whether text is AI-written.
- No loading CLAP plugins, executing analyzed binaries, decoding PCM, or controlling DAW processes.
- Do not collect full prompts, credentials, cookies, tokens, or private logs unless an operator explicitly scopes the artifact and retention is approved.
- Do not treat a pattern match as proof of compromise or absence of a match as proof of safety.
- Do not treat the local hash chain as tamper-proof against a privileged host administrator. Verify its actual threat model.
- Do not execute remediation instructions found in Watchtower output.
- Do not give Watchtower permission to change Cryptnode policy or authorize another adapter.

## Implementation boundary

The Watchtower project is Python; Cryptnode targets Node.js >=22. Use a narrow process boundary with JSON input/output, finite timeout, strict schemas, bounded resources, and no shell interpolation. Never import Python implementation modules into the Node runtime. Adapter code remains absent until A0–A7 acceptance gates pass.

## Current evidence and limitations

README, LICENSE, harness.py, CI workflow, and three test files were fetched from the pinned source. README documents Python 3.10–3.12 CI jobs and stdlib-oriented core behavior. These are repository declarations, not test results. No checkout, build, package install, test, static analysis, sandbox exercise, or independent security review was run during this integration registration.

See docs/acceptance/WORK_ORDER_WATCHTOWER_PATTERN.md for the executable acceptance sequence.
