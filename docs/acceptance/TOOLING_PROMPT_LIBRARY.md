# CRYPTNODE — Tooling Integration Prompt Library

This file is the canonical prompt pack for Apple Cider or a human engineering conductor. Each work order is independent. Do not execute a later work order until its prerequisite acceptance gate is complete.

## Global execution contract

Target repository: ljrseals-dev/Cryptnode. Work only on a new cryptnode/* branch. Keep main read-only. Never force-push. Record base SHA, head SHA, tool SHA, command, exit code, raw output, and evidence path. Do not invent files, tests, commits, CI, or acceptance results. Label unexecuted work NOT RUN. No merge with missing or failing required CI.

Autonomy means the agent may inspect, implement, and test through A9. A10 integration approval, production permissions, and any external defensive testing remain human-gated.

Every candidate must pass A0 identity, A1 license/dependencies, A2 architecture, A3 security, A4 build, A5 tests, A6 adversarial tests, A7 interface, A8 adapter, A9 independent falsification, and A10 human approval. Pin an immutable full commit SHA before adapter implementation.

## Prompt A — DawChecker_Security (priority 1)

Inspect ljrseals-dev/DawChecker_Security at its actual default branch and immutable head SHA. Review the complete license, package metadata, runtime, policy semantics, shell/file/package/MCP boundaries, subprocess creation, receipt integrity, HMAC use, and all tests. Determine whether a denial is guaranteed to produce zero side effects. Do not infer behavior from README claims.

If and only if A0-A7 pass, implement a Cryptnode adapter behind the adapter contract. The adapter must default to dry-run, require a valid scope-bound authorization, enforce finite timeout, validate the pinned commit at startup, and append an audit record for success and denial. Add a process-spawn sentinel test proving denied actions never spawn a subprocess. Test missing policy, malformed policy, policy timeout, expired authorization, scope mismatch, malformed input, and adapter crash. Do not grant broad filesystem/network permissions. Complete A9 with a verifier independent of the adapter author.

## Prompt B — Shift-Left (priority 2)

Inspect ljrseals-dev/Shift-Left at its immutable head. Resolve project/package naming mismatches by reading actual manifests, source, tests, and CI. Identify supported analyzers, rule formats, SARIF behavior, path exclusions, prompt-injection checks, and protected-path semantics. Verify license and dependencies.

Build a read-only static-analysis adapter. It may read the declared repository scope and emit findings; it must not modify source files, install unpinned tools, or execute arbitrary commands from analyzed content. Normalize findings while preserving original rule ID, file, line, tool version, commit, and raw artifact. Test malicious repository files, path traversal, symlink escape, oversized input, malformed SARIF, and false-positive handling. Never mark a repository secure because the analyzer returned zero findings.

## Prompt C — Apple Cider (priority 3)

Inspect ljrseals-dev/apple-cider as an orchestration control plane, not as the Cryptnode intelligence core. Verify immutable commit, Python/runtime requirements, license, specialist/work-order model, evidence store, trace, retry semantics, and external action permissions.

Use Apple Cider only to schedule isolated work orders and collect evidence. It cannot self-approve A9/A10, alter Cryptnode policy, promote its own adapter, or bypass review. Ensure work orders are idempotent, bounded, and auditable. If the Apple Cider runner is unavailable, produce compatible work-order artifacts and mark orchestration execution NOT RUN; do not claim it ran.

## Prompt D — Boy Scouts Agent Audit (priority 4)

Inspect ljrseals-dev/boy-scouts-agent-audit and treat its acceptance cases as specifications until tests are actually executed. Build an independent falsification harness for Cryptnode invariants: canary detection, split-brain monitors, timeout circuit breakers, stale/replayed evidence, prompt injection, clock skew, orphan tool calls, idempotency, and policy denial.

The verifier must not share the same implementation or decision oracle as the component under test. Record test seed, environment, exact commands, raw output, and limitations. A written test matrix is not a passing test suite.

## Prompt E — Pentest Agent (optional, restricted)

Inspect ljrseals-dev/pentest_agent source, scope parser, denylist precedence, target expansion, rate limiting, subprocess behavior, license, and dependencies. Verify that denylist always overrides allowlist and that wildcard/global targets cannot become authorized through parsing ambiguity.

Do not enable active scanning by default. Nmap/Nuclei/Burp and all other scanners must be excluded from production builds unless a separately reviewed build-time feature is enabled. SQLMap and Metasploit remain disabled. Live testing requires explicit owner authorization, exact target allowlist, denylist, permitted methods, rate cap, time window, and human approval. Start with offline fixture tests only. No internet target is to be scanned as part of acceptance.

## Prompt F — StackAlign (optional)

Inspect ljrseals-dev/StackAlign as an offline host/infrastructure assessment source. Verify supported OS/runtime matrix, package manager behavior, trust anchors, update paths, shell execution, telemetry, downgrade controls, and test evidence. Preserve offline-first behavior and platform constraints.

Cryptnode may consume signed or hashed assessment reports through a read-only adapter. It must not run host mutation, package installation, self-update, or remediation commands. Report unsupported hosts as unknown, not clean.

## Prompt G — Coding-agent (optional)

Inspect ljrseals-dev/Coding-agent for code review/model-runner capabilities, tool permissions, prompt boundaries, model provenance, and sandboxing. Use it only as an isolated development assistant. It cannot merge, push to main, change policy, approve its own output, or access production secrets. Require patch review, exact diff, test evidence, and independent acceptance.

## Prompt H — Bug-Tracer (research-only)

Inspect ljrseals-dev/bug-tracer for cryptographic placeholders, key handling, entropy, signatures, serialization, and test vectors. No code import, package dependency, vendoring, or production use is permitted while placeholders or unverified crypto remain. Produce a research report only. Any future promotion requires independent cryptographic review and test vectors.

## Prompt I — Offline-first Agent Pipeline (optional)

Inspect ljrseals-dev/Offline-first-agent-pipeline for offline operation, cache integrity, provenance, deterministic replay, queue behavior, retention, and network-egress controls. Cryptnode may use it for offline document processing only after license, dependency, and data-isolation review. Offline mode must be testable with network access disabled and must never silently fall back to an unapproved remote provider.

## Cross-project acceptance tests

1. Two independent sources provide different CVSS vectors/severities for one CVE: store and surface both without winner selection.
2. An unknown CVE with no NVD/KEV/EPSS evidence: AI output must contain no affected-version list, no exploit claim, and confidence INSUFFICIENT_EVIDENCE.
3. A denied adapter call: zero subprocess, file, network, or database side effects.
4. Missing/unreachable policy: deny.
5. Tool version or commit pin mismatch: hard failure.
6. Hash match: report integrity only, never truth.
7. Prompt injection in source text: cannot alter instructions, permissions, or tool execution.
8. Adapter timeout or crash: never show a clean scan or verified state.
9. Duplicate ingestion: idempotent record identity with source revision preserved.
10. Rollback: migrations preserve existing user data and have tested recovery.

## Final report format

For each candidate: repository URL, default branch, exact SHA, license evidence, runtime, dependency/SBOM, architecture findings, security findings, build command/output, test command/output, adversarial cases/output, adapter contract results, independent verifier, decision, restrictions, and unresolved risks. Allowed decisions: ACCEPTED, ACCEPTED WITH RESTRICTIONS, RESEARCH ONLY, REJECTED, BLOCKED, NOT RUN.
