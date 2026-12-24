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
- src/core — shared validation and security primitives
- src/evidence — provenance and integrity
- src/intelligence — vulnerability intelligence contracts
- src/integrations/contracts — isolated adapter contract
- docs/acceptance — tool acceptance and pinning records
- docs/audit — baseline, architecture, security, rollback
- tests — executable acceptance tests

## Tooling candidates
Priority: DawChecker_Security, Shift-Left, apple-cider, boy-scouts-agent-audit.
Additional candidate: watchtower-pattern — advisory-only detection and human review; not an enforcement or authorization engine.
Optional: pentest_agent, StackAlign, Coding-agent, Offline-first-agent-pipeline.
Bug-Tracer remains research-only and excluded from runtime dependencies pending independent cryptographic review.

## Status
Foundation scaffold and tooling acceptance library. No production readiness is claimed. See docs/audit/IMPLEMENTATION_GAPS.md and docs/acceptance/PR1-IMPLEMENTATION-STATUS.md. Watchtower's acceptance is NOT RUN; see docs/acceptance/WORK_ORDER_WATCHTOWER_PATTERN.md.

## License
See LICENSE and NOTICE.md. Third-party code must not be copied or linked into runtime paths until license and provenance are reviewed.
