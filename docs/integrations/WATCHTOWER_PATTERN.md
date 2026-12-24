# Watchtower Pattern — Cryptnode Integration

**Upstream:** [ljrseals-dev/watchtower-pattern](https://github.com/ljrseals-dev/watchtower-pattern)  
**Pinned commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Observed version:** `1.0.3`  
**License:** MIT; preserve upstream attribution and license notices  
**Integration:** `src/integrations/watchtower`  
**Authority:** Advisory-only

## Structured evidence ingestion

The adapter invokes the upstream CLI using the documented argument order, supplies a per-run SQLite database path before the `scan` subcommand, and exports the resulting `findings` rows from that temporary database. It validates the JSON payload and maps producer fields into typed Cryptnode observations while preserving each signal's raw producer data.

The original CLI stdout is retained as a separate source artifact. The normalized `findings` collection is not a Cryptnode-verified severity assessment: producer scores, tiers, guidance, and signal weights remain attributed to Watchtower. Empty findings are a valid completed scan only when the CLI and database export both complete successfully.

## Usage

```ts
import { runWatchtowerScan } from "@ljrseals-dev/cryptnode/watchtower";

const result = await runWatchtowerScan({
  checkoutPath: "/opt/watchtower-pattern",
  targetPath: "/srv/approved-scope/mcp-events.jsonl",
  allowedRoots: ["/srv/approved-scope"],
  mode: "mcp-log",
  timeoutMs: 60_000,
  maxOutputBytes: 2 * 1024 * 1024
});

if (result.status === "completed") {
  for (const finding of result.findings) {
    // Store as advisory evidence with producer identity and raw source retained.
  }
}
```

Supported modes: `files`, `input`, `auth-log`, `mcp-log`, `music-tree`, `clap-tree`, `audio-tree`, and `audio-call-log`.

## Trust and execution boundary

- Every result contains `advisoryOnly: true`, producer identity, pinned commit, execution ID, timestamps, input descriptor hash, raw stdout hash, and typed producer findings.
- The input descriptor hash covers the mode and canonical path. It is not a hash of the target file or directory contents.
- Callers must supply one or more explicit `allowedRoots`; missing roots fail closed.
- The adapter canonicalizes the target and roots, rejects targets outside the roots, rejects symlinks and special filesystem objects in the scan tree, and enforces a 10,000-file, 512 MiB, and 32-level preflight budget.
- A preflight cannot eliminate time-of-check/time-of-use races if another process changes the target concurrently. Use immutable snapshots or an OS-enforced read-only sandbox.
- A successful process means only that the CLI and findings export completed successfully. It does not mean the target is safe or clean.
- Timeout, output cap, nonzero exit, missing Python, malformed database output, or pin/working-tree mismatch must remain an error/unknown result. Never map them to CLEAN.
- Scores, tiers, guidance, and signal weights are producer claims, not Cryptnode-verified severity or proof of compromise.
- Watchtower remains a separate Python process; no Python modules are imported into Cryptnode's Node.js runtime.
- The adapter does not itself enforce OS-level network isolation, filesystem sandboxing, CPU/memory quotas, or immutable evidence storage. Deploy it inside an externally enforced offline, least-privilege sandbox before processing untrusted inputs.
- Use only explicitly authorized local paths. Do not pass secrets, credentials, cookies, or unrestricted user-home directories by default.
- No automated blocking, deletion, quarantine, remediation, reporting, or third-party contact is exposed.

## Upstream behavior

Watchtower is used as supplied at the pinned commit. This integration does not modify the upstream repository.

## Verification status

Milestone 2 adds structured SQLite-backed finding ingestion. Milestone 3 adds explicit authorized-root scope checks, symlink rejection, and traversal budgets. Build, typecheck, tests, and benign-fixture execution remain pending CI and runtime validation.
