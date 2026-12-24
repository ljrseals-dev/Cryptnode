# CRYPTNODE-ACCEPTANCE-01 — Tooling Master Work Order

**Status:** IN PROGRESS — DawChecker A0-A3 source assessment recorded; A4-A10 remain NOT RUN.  
**Target:** ljrseals-dev/Cryptnode  
**Conductor:** Apple Cider when available; otherwise execute child work orders manually without fabricating orchestration evidence.

## Priority sequence
1. DawChecker_Security — runtime policy evaluation; currently BLOCKED pending A4-A9 evidence and security restrictions.
2. Shift-Left — static analysis/code intelligence; do not start until DawChecker's decision is resolved.
3. apple-cider — orchestration/control plane.
4. boy-scouts-agent-audit — independent acceptance/falsification.
5. pentest_agent — optional isolated authorized defensive validation.
6. StackAlign — optional host/infrastructure audit.
7. Coding-agent — optional development tooling.
8. Offline-first-agent-pipeline — optional offline processing.
9. bug-tracer — RESEARCH ONLY; never enter runtime dependency graph until cryptographic implementation is independently reviewed.

## A0–A10 gates
A0 identity; A1 license/dependencies; A2 architecture; A3 security boundaries; A4 build; A5 existing tests; A6 adversarial tests; A7 interface; A8 adapter; A9 independent falsification; A10 human approval.

## Current DawChecker assessment
- A0: PASS — repository/default branch/main commit identified.
- A1: PARTIAL — Apache-2.0 license and direct requirements inspected; transitive license/SBOM and upstream attribution review NOT RUN.
- A2: PASS — core, policy, approval memory, receipts, classifiers, CLI, and wrapper inspected.
- A3: BLOCKED — host enforcement is external; storage/policy validation and identity binding risks remain.
- A4-A10: NOT RUN.

## Promotion rule
No candidate becomes a production dependency until A0-A9 pass, immutable SHA is pinned, restrictions are documented, and a human reviewer approves A10. Pentest capabilities remain compiled out by default; no scan runs without explicit asset-owner authorization and exact scope. SQLMap/Metasploit remain disabled pending separate review.

## Cross-tool invariants
- Tool outputs are untrusted input.
- Denial must cause zero target side effects.
- Conflicting severity/CVSS claims for one CVE are all preserved and surfaced.
- An unsupported CVE ID with no source evidence must not produce affected versions or exploit claims; return INSUFFICIENT_EVIDENCE.
- Tool health failure cannot imply a clean scan.
- Adapter identity mismatch is a hard failure.
