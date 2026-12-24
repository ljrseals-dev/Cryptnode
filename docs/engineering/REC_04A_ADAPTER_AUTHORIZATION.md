# REC-04A — Mandatory Adapter Authorization

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04a-mandatory-adapter-authorization`  
**Base:** `27fa91bf27f0f8635f4d60a9f2b7acede17f3eb7`  
**Verified code head:** `d8412d55a9ff571686fa6690b716f43ccce7e485`  
**Status:** IMPLEMENTED ON BRANCH — EXACT-HEAD CI VERIFIED; PR #24 OPEN

## Scope

This milestone closes the adapter control-flow gap that allowed Watchtower and God Hand to reach child-process execution without invoking the shared `AuthorizationEngine`.

## Changes

- Adds `src/authorization/adapter-gate.ts`.
- Requires both adapters to receive an authorization request and an existing, explicitly scoped workspace root.
- Binds each request to one exact operation:
  - `watchtower.scan`
  - `god-hand.replay.monitor`
- Binds the exact target asset, requested path set, and allowed-root set. Extra or substituted paths/roots are denied.
- Requires a human principal assertion, non-empty approval evidence reference, and expiring policy assertion.
- Records the decision before temporary workspace creation.
- Moves Watchtower and God Hand temporary workspaces under the approved workspace root.
- Runs Watchtower's previously unused target-scope preflight before authorization and before subprocess execution.
- Adds tests for missing authorization, asserting that no child process is spawned and no temporary workspace is created.

## Important trust limitation

The `AuthorizationRequest` is supplied by the host caller. This gate enforces its structure and exact operation/path binding, but does not authenticate the human principal, verify the approval evidence against an independent authority, or resolve policy versions through a trusted registry. A caller able to fabricate this request may still fabricate the asserted approval. Do not treat this milestone as a complete authenticated approval system.

The authorization audit is still in-memory. This is not OS-enforced sandboxing. Application path checks do not eliminate symlink/TOCTOU races. Worker isolation, durable audit, trusted approval authority, and independent falsification/attack validation remain open.

## Verification gate

- Exact-head GitHub Actions Node job passed typecheck, build, all 53 tests, dependency audit step, and build-evidence artifact upload (run `51528082494`).
- Exact-head Python inference job passed (run `51528082494`).
- Watchtower pinned fixture passed (run `51528082440`).
- God Hand pinned monitor replay passed (run `51528082517`).
- The new denial tests assert zero `spawn` calls and no temporary workspace creation.
- No merge with missing, red, or stale CI.
- Apple Cider model-backed execution and independent `review_falsifier` / `review_attack_validator` reviews are NOT RUN in this environment.
