# Watchtower Pattern — Cryptnode Integration

**Upstream:** [ljrseals-dev/watchtower-pattern](https://github.com/ljrseals-dev/watchtower-pattern)  
**Pinned commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Observed version:** `1.0.3`  
**License:** MIT; preserve upstream attribution and license notices  
**Integration:** `src/integrations/watchtower`  
**Authority:** Advisory-only

## What is integrated

Cryptnode provides a TypeScript process adapter that invokes the existing Watchtower Python CLI from a separately checked-out, exact, clean pinned source tree. It supports the upstream read-only scan surfaces: file-integrity, input anomaly, authentication log, MCP request log, static DAW/skill tree, CLAP bundle inventory, WAV/audio tree, and audio-call log scans.

The adapter uses argument arrays with `shell: false`, validates the pinned Git commit and clean working tree before execution, gives the child process an isolated temporary home directory, bounds execution time and captured output, and hashes the request descriptor and raw stdout. Raw output is preserved as an opaque artifact; this first integration does not pretend the human-readable CLI output is a normalized machine-readable finding schema.

## Usage

```ts
import { runWatchtowerScan } from "@ljrseals-dev/cryptnode";

const result = await runWatchtowerScan({
  checkoutPath: "/opt/watchtower-pattern",
  targetPath: "/srv/approved-scope/mcp-events.jsonl",
  mode: "mcp-log",
  timeoutMs: 60_000,
  maxOutputBytes: 2 * 1024 * 1024
});
```

Supported modes: `files`, `input`, `auth-log`, `mcp-log`, `music-tree`, `clap-tree`, `audio-tree`, and `audio-call-log`.

## Trust and execution boundary

- Every result contains `advisoryOnly: true`, producer identity, pinned commit, execution ID, timestamps, input descriptor hash, raw output hash, exit code, and limitations.
- A successful scan means only that the CLI completed successfully. It does not mean the target is safe or clean.
- Timeout, output cap, nonzero exit, missing Python, or pin/working-tree mismatch must be handled as an error/unknown result. Never map them to CLEAN.
- The adapter does not parse human-readable output into verified severity, incident status, or policy decisions.
- Watchtower remains a separate Python process; no Python modules are imported into Cryptnode's Node.js runtime.
- The adapter does not itself enforce OS-level network isolation, filesystem sandboxing, CPU/memory quotas, or immutable evidence storage. Deploy it inside an externally enforced offline, least-privilege sandbox before processing untrusted inputs.
- Use only explicitly authorized local paths. Do not pass secrets, credentials, cookies, or unrestricted user-home directories by default.
- No automated blocking, deletion, quarantine, remediation, reporting, or third-party contact is exposed.

## Upstream behavior

Watchtower is used as supplied at the pinned commit. This integration does not modify the upstream repository or require upstream source remediation. Its detection limitations remain upstream limitations and are carried into the Cryptnode result.

## Verification status

The source and integration design were reviewed through GitHub. Unless CI reports otherwise, code must be treated as **WRITTEN — NOT COMPILED/RUN**. Build, typecheck, unit-test, and CI evidence must be recorded against the integration pull request.