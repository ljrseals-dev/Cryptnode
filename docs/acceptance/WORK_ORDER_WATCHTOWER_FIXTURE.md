# Work Order — Real Pinned Watchtower Fixture Execution

**Target:** `ljrseals-dev/Cryptnode`  
**Upstream:** `ljrseals-dev/watchtower-pattern`  
**Pinned commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`

## Purpose

Exercise Cryptnode's actual Node-to-Python adapter against the exact pinned Watchtower source using disposable, synthetic, local fixtures. This is not a penetration test and does not contact external systems.

## Positive fixture

A temporary text file contains a known test phrase used by Watchtower's own input adapter test. Expected result: process completes, raw stdout and output hash are retained, and structured findings include the `input_injection_pattern` signal. The result remains advisory-only.

## Negative fixture

A separate harmless text file is scanned. Expected result: successful completion and zero stored findings.

## Isolation

- CI checks out the exact immutable Watchtower commit and verifies a clean working tree.
- No Watchtower third-party dependencies are installed; its core harness uses Python standard library only.
- Both fixtures are created in a temporary directory and deleted after the run.
- Cryptnode's explicit allowed-root guard is used for both scans.
- The workflow does not supply credentials or secrets to the child process.
- The adapter itself does not guarantee network denial, CPU/memory cgroups, or filesystem namespace isolation. CI runner isolation is the outer boundary; this does not establish a production sandbox.

## Acceptance

- Pinned commit matches exactly.
- Positive fixture returns `completed` and expected signal.
- Negative fixture returns `completed` and no findings.
- Raw output hash is a 64-character SHA-256 digest.
- Any timeout, process error, pin mismatch, malformed output, or unexpected finding fails the workflow.

## Verification record

**Acceptance result:** PASS in GitHub Actions run `51487394913` on PR #12. The exact pinned Watchtower commit was verified; the positive fixture completed with `input_injection_pattern`, the harmless fixture completed with zero findings, and raw output/hash provenance was emitted. Cryptnode CI run `51487394996` also passed build, typecheck, and tests. No local fixture scan is claimed; execution was performed by the GitHub-hosted CI runner.
