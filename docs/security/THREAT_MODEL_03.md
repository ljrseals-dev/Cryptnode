# Threat Model 03

## Assets

- Original source evidence (bytes + hashes)
- Authorization decisions and audit records
- Vulnerability source records vs assessments
- Adapter outputs (untrusted by default)

## Adversaries

- Malicious or compromised scanner/tool output
- Path traversal / symlink escape attempts against adapters
- Attempted subprocess spawn without authorization
- Stale or conflicting intelligence presented as authoritative
- AI-generated conclusions presented as source evidence

## Controls (current)

| Threat | Control | Status |
|--------|---------|--------|
| Unauthorized subprocess | AuthorizationEngine default DENY; audit forbids spawn-on-DENY | Implemented (not yet wired to all adapters) |
| Path escape | Application-level containment checks | Implemented (not OS sandbox) |
| Missing/expired auth | Explicit rejection codes | Implemented |
| AI upgrade to verified | Decision gate forces INSUFFICIENT_EVIDENCE | Implemented |
| Conflicting claims | Preserve all claims; no silent resolution | Partial |
| Untrusted tool output | Contracts mark verificationStatus | Existing |

## Residual risks

- No OS isolation (namespaces/seccomp/cgroups) — BLOCKED on non-supporting hosts
- Adapters not yet required to call authorization host before spawn
- No durable append-only store; evidence can be overwritten if caller does so
- No network egress controls beyond policy fields

## Fail-closed posture

If isolation cannot be enforced, report BLOCKED and refuse privileged execution.
If authorization is missing, DENY.
If evidence is insufficient, return INSUFFICIENT_EVIDENCE — never invent support.
