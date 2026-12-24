# Watchtower Pattern — Cryptnode Integration

**Upstream:** [ljrseals-dev/watchtower-pattern](https://github.com/ljrseals-dev/watchtower-pattern)  
**Pinned commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Observed version:** `1.0.3`  
**License:** MIT; preserve upstream attribution and license notices  
**Cryptnode integration:** `src/integrations/watchtower`  
**Decision:** ACCEPTED FOR ADVISORY-ONLY INTEGRATION; deployment sandbox remains a mandatory external control.

## Delivered

- Pinned, clean-checkout-verified invocation of the upstream CLI.
- Eight supported scan modes: `files`, `input`, `auth-log`, `mcp-log`, `music-tree`, `clap-tree`, `audio-tree`, and `audio-call-log`.
- Structured SQLite finding export and strict producer-schema validation.
- Preservation of raw CLI output, raw-output SHA-256, producer identity, timestamps, execution ID, and typed producer findings.
- Explicit allowed-root authorization, canonical path checks, symlink/special-file rejection, and preflight budgets (10,000 files, 512 MiB, 32 directory levels).
- `shell: false`, temporary HOME/TMP, bounded timeout and output capture.
- Advisory-only result type. No blocking, deletion, quarantine, remediation, policy authorization, or third-party contact.
- Positive and negative integration fixtures against the real pinned upstream checkout.

## Verification evidence

| Gate | Result | Evidence |
|---|---|---|
| Cryptnode build/typecheck/tests for fixture PR | PASS | CI run [51487394996](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51487394996) |
| Pinned Watchtower positive/negative fixture execution | PASS | [Fixture run 51487394913](https://github.com/ljrseals-dev/Cryptnode/actions/runs/51487394913) |
| Exact upstream revision and clean checkout | PASS | Enforced by fixture workflow |
| Positive fixture | PASS | Detected expected `input_injection_pattern` advisory |
| Negative fixture | PASS | Harmless text returned zero findings |
| Local build/test in this authoring session | NOT RUN | GitHub Actions is the execution evidence |

The positive and negative fixtures are synthetic local data. They do not constitute a penetration test, a full scanner validation, or proof that an arbitrary target is safe.

## Required deployment controls — not supplied by this adapter

The adapter is not an OS sandbox. Before scanning untrusted or production data, deployment MUST enforce:

1. A disposable, unprivileged worker/container or equivalent OS sandbox.
2. Read-only target mounts and a separate writable scratch directory for the temporary SQLite database.
3. Network isolation (deny egress by default); no credentials, host sockets, SSH agents, or cloud metadata access.
4. CPU, memory, process-count, file-size, disk, and wall-clock quotas.
5. Immutable input snapshots to reduce time-of-check/time-of-use races.
6. Restricted output retention and access control for logs and findings.

Until these deployment controls are implemented and independently tested, use Watchtower only on synthetic fixtures or explicitly approved, non-sensitive local data in a separately isolated environment. Do not describe the adapter itself as sandboxed or production-ready.

## Evidence semantics

- Watchtower scores, tiers, guidance, and signal weights remain **producer claims**.
- A finding is not proof of compromise; no finding is not proof of safety.
- SHA-256 identifies bytes; it does not prove the truth of a claim.
- The input descriptor hash covers scan mode and canonical path, not the scanned file contents.
- Timeout, output-limit, process error, malformed output, pin mismatch, or scope rejection must remain error/unknown states, never CLEAN.
- Watchtower source remains unchanged at the pinned upstream revision.

## Rollback

Disable calls to `runWatchtowerScan` and remove the separately provisioned pinned checkout. Cryptnode's core evidence and intelligence modules do not require Watchtower. Do not delete retained evidence as part of rollback.

## Final status

The **Cryptnode-side advisory integration and CI fixture acceptance are complete**. The external OS sandbox, immutable evidence storage, and production deployment validation are **NOT IMPLEMENTED / NOT RUN** and remain explicit release blockers for any production use.
