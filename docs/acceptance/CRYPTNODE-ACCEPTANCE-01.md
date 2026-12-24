# CRYPTNODE-ACCEPTANCE-01 — Tooling Master Work Order

**Status:** NOT RUN  
**Target:** ljrseals-dev/Cryptnode  
**Conductor:** Apple Cider when available; otherwise execute child work orders manually without fabricating orchestration evidence.

## Priority sequence
1. DawChecker_Security — runtime security/policy gate.
2. Shift-Left — static analysis and code intelligence.
3. apple-cider — engineering orchestration/control plane.
4. boy-scouts-agent-audit — independent acceptance/falsification.
5. watchtower-pattern — read-only detection and human-review evidence.
6. pentest_agent — optional isolated authorized defensive validation.
7. StackAlign — optional host/infrastructure audit.
8. Coding-agent — optional development tooling.
9. Offline-first-agent-pipeline — optional offline processing.
10. bug-tracer — RESEARCH ONLY; never enter runtime dependency graph until cryptographic implementation is independently reviewed.

## A0–A10 gates
A0 identity; A1 license/dependencies; A2 architecture; A3 security boundaries; A4 build; A5 existing tests; A6 adversarial tests; A7 interface; A8 adapter; A9 independent falsification; A10 human approval.

## Promotion rule
No candidate becomes a production dependency until A0–A9 pass, immutable SHA is pinned, restrictions are documented, and a human reviewer approves A10. Pentest capabilities remain compiled out by default; no scan runs without explicit asset-owner authorization and exact scope. SQLMap/Metasploit remain disabled pending separate review.

Watchtower is a detection-and-review component only. It cannot authorize, block, quarantine, delete, contact third parties, execute remediation, or independently label an asset safe. Its alerts are signals for human review, not proof of compromise.

## Cross-tool invariants
- Tool outputs are untrusted input.
- Denial must cause zero side effects.
- Conflicting severity/CVSS claims for one CVE are all preserved and surfaced.
- An unsupported CVE ID with no source evidence must not produce affected versions or exploit claims; return INSUFFICIENT_EVIDENCE.
- Tool health failure cannot imply a clean scan.
- Adapter identity mismatch is a hard failure.
- Watchtower alert scores and advisory tiers never become automatic enforcement actions.
