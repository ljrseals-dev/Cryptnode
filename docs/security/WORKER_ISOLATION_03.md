# Worker Isolation 03

## Intent

External tool execution must run under OS-enforced isolation when available.

## Investigated mechanisms

- Linux namespaces (user, mount, network, pid)
- seccomp-bpf
- cgroups v2 (cpu, memory, pids)
- Read-only root + tmpfs workspaces
- Capability dropping
- No host credential / SSH agent / cloud metadata mounts

## Current status: BLOCKED / PLANNED

Cryptnode does **not** claim Node.js path checks as a sandbox.

Application-level path preflight and authorization are necessary but insufficient.

## Supported / unsupported

| Platform | Isolation | Status |
|----------|-----------|--------|
| Linux with user namespaces + seccomp + cgroups v2 | Full target profile | PLANNED |
| Linux without those features | Fail closed | BLOCKED |
| macOS / Windows | Not supported for privileged workers | BLOCKED |

## Policy

Network remains disabled unless an explicit AuthorizationScope.networkDestinations entry authorizes a specific destination and operation.

No privileged containers. No uncontrolled filesystem access.

When the host cannot enforce the profile, the adapter must return BLOCKED and must not spawn.
