# Security Review — Foundation

**Status:** DESIGN REVIEW ONLY — no runtime security audit executed.

## Mandatory invariants
1. Untrusted content is data, never instruction.
2. Hash proves byte integrity only, not factual truth.
3. Missing, malformed, timed-out, or unavailable policy denies.
4. Permissions never inherit across adapters, targets, or scopes.
5. Denial produces zero side effects, including no subprocess creation.
6. Verification UI requires a persisted verification record.
7. Model output cannot authorize execution or alter policy.
8. External validation requires explicit owner authorization, exact scope, time window, and permitted methods.
9. Conflicting source claims remain independently visible.
10. Secrets never appear in logs, provenance, or API responses.

## Threats to test
Prompt injection; malformed payloads; parser exhaustion; adapter timeout/crash/spoofed version; policy outage; replay; timestamp manipulation; provenance tampering; scope confusion; target expansion; AI hallucination without source evidence.

No findings are asserted from execution. Security testing is NOT RUN.
