# CRYPTNODE

**Connected Intelligence. Verified Evidence. Defensive Security.**

Cryptnode is an evidence-first cybersecurity intelligence library for vulnerability intelligence, software and hardware identity, defensive assessments, and source-grounded research.

## Principles
- Preserve original source records separately from normalized intelligence.
- Hashes prove byte integrity, never factual truth.
- Treat documents, API responses, tool output, and model output as untrusted data.
- Deny by default when authorization or policy is absent, malformed, or unavailable.
- Preserve conflicting source assessments; never silently choose a winner.
- Never claim a build, scan, test, or verification ran without evidence.

## Layout
- `src/core` — shared validation and security primitives
- `src/evidence` — provenance and integrity
- `src/intelligence` — vulnerability intelligence contracts
- `src/integrations/contracts` — isolated adapter contract
- `src/integrations/watchtower` — pinned Watchtower advisory scanner adapter
- `docs/acceptance` — tool acceptance and pinning records
- `docs/audit` — baseline, architecture, security, rollback
- `tests` — executable acceptance tests

## Tooling candidates
Priority: DawChecker_Security, Shift-Left, apple-cider, boy-scouts-agent-audit.
Integrated advisory scanner: [watchtower-pattern](https://github.com/ljrseals-dev/watchtower-pattern), pinned at `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`.
Optional: pentest_agent, StackAlign, Coding-agent, Offline-first-agent-pipeline.
Bug-Tracer remains research-only and excluded from runtime dependencies pending independent cryptographic review.

## Watchtower integration
Cryptnode can invoke a separately checked-out, pinned Watchtower CLI for file, input, authentication, MCP, DAW/skill, CLAP, WAV/audio, and audio-call scans. Results are advisory-only and retain raw output and provenance. The adapter does not autonomously block, delete, quarantine, remediate, or contact third parties. See `docs/integrations/WATCHTOWER_PATTERN.md`.

## Status
Foundation scaffold plus pinned Watchtower advisory integration, structured evidence ingestion, and explicit scan-scope checks. Cryptnode CI build/typecheck/tests pass; the pinned Watchtower positive/negative fixture integration passes on GitHub Actions. Dependency audit is clean with Vitest 5.1.2. A committed lockfile and production-grade OS sandbox remain outstanding. No production readiness is claimed. See `docs/audit/IMPLEMENTATION_GAPS.md` and `docs/acceptance/PR1-IMPLEMENTATION-STATUS.md`.

## License
See LICENSE and NOTICE.md. Third-party code must not be copied or linked into runtime paths until license and provenance are reviewed.
