# Security Acceptance 03

## Gates with tests

| Gate | Negative tests present | Status |
|------|------------------------|--------|
| Missing authorization | Yes (engine tests) | Implemented — NOT VERIFIED (execution pending) |
| Expired authorization | Yes | Same |
| Scope / operation mismatch | Yes | Same |
| Path traversal | Yes | Same |
| Spawn-on-DENY | Yes (throws) | Same |
| AI-only upgrade | Yes (decision gate) | Same |
| Hash failure → INSUFFICIENT | Yes | Same |

## Gates without full tests yet

- Symlink escape under realpath
- Resource exhaustion
- SSRF destinations
- Malformed scanner output
- Replay-chain tampering
- Corrupt SBOM

## Isolation

OS isolation: BLOCKED / PLANNED — no claim of sandbox from path checks.
