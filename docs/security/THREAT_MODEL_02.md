# Threat Model 02

**Scope:** Cryptnode TypeScript library and its Watchtower / God Hand adapters.  
**Security posture:** defensive, evidence-first, advisory-only.

## Assets

- Original acquired evidence bytes and source metadata.
- Evidence digests and acquisition timestamps.
- Source assertions, vulnerability assessments, and conflict history.
- Adapter inputs, scan scopes, temporary databases, raw output, and forensic records.
- Dependency manifests, lockfiles, SBOMs, CI credentials, and release artifacts.
- Authorization decisions and audit records.

## Trust boundaries

1. **External source → evidence validator:** all URLs, API responses, documents, timestamps, hashes, and metadata are untrusted.
2. **AI/model → intelligence claim:** model output is an assertion, never an authenticated source record or policy decision.
3. **Cryptnode → external process:** subprocess arguments, environment, filesystem access, output size, runtime, and permissions require independent controls.
4. **Adapter → upstream tool:** upstream output is untrusted even when the source commit is pinned.
5. **CI → dependency supply chain:** package ranges and dynamically generated lockfiles are not immutable dependency evidence.
6. **Operator → scan scope:** path containment is not equivalent to asset-owner authorization.

## Threats and controls

| Threat | Existing control | Residual risk / required work |
|---|---|---|
| Malformed evidence payload | Runtime structural validator; malformed top-level input rejected | Add strict schema versioning, unknown-key policy, size limits |
| Credential-bearing URL | URL user-info rejected | Redact sensitive query parameters; consider host policy |
| Non-HTTP URL | HTTP/HTTPS only | DNS/IP/redirect/SSRF policy is not implemented because no fetcher exists |
| Invalid digest | SHA-256 shape validation | Verify bytes against stored immutable content; authenticity still separate |
| Invalid timestamp | `Date.parse` finite check | Enforce strict RFC3339 and timezone semantics |
| Spoofed source identity | Non-empty source organization | Verify signatures/keys or authenticated acquisition identity |
| Path traversal | Canonical root boundary checks | Add OS namespace isolation and adversarial race tests |
| Symlink traversal | lstat checks and recursive Watchtower symlink rejection | TOCTOU remains; use immutable snapshots and OS sandbox |
| Oversized target | Watchtower count/byte/depth limits | God Hand replay file size and aggregate resource quotas need OS enforcement |
| Process injection | `spawn` with `shell: false` | Constrain executable identity, environment, filesystem, and privileges |
| Malformed tool output | Watchtower parser validates object/field shapes | Add size/depth/field bounds and fuzz tests |
| Replay tampering | God Hand forensic chain verification | Chain is not signed; protect key/anchor outside worker |
| Missing authorization | Adapter contract defines deny-by-default invariant | **Critical gap:** adapters do not call policy; fail closed before process creation |
| Model hallucination | Evidence/claim separation principle | Explicit `INSUFFICIENT_EVIDENCE` result gate not implemented |
| Dependency compromise | Audit/SBOM workflow exists | No committed lockfile; current build uses ranges |
| Resource exhaustion | Time/output and Watchtower traversal limits | OS-enforced CPU, memory, process, disk, and file-size quotas absent |

## Required security invariants

- Deny by default; no subprocess before a valid authorization decision.
- Authorization binds principal, target identity, canonical scope, permitted operation, expiry, and policy version.
- No implicit network access; default worker egress deny.
- No credentials, host sockets, SSH agents, or cloud metadata access in scanner workers.
- No autonomous remediation, deletion, quarantine, containment, or third-party contact.
- Model output cannot authorize execution, modify policy, or upgrade evidence verification state.
- Preserve raw source bytes and competing claims; never silently overwrite.
- A SHA-256 match proves byte equality only.
- Timeout, parser error, policy failure, missing output, or invalid chain is an error/unknown state, never CLEAN.
- External process isolation must be enforced by the operating system or an equivalent isolated worker, not represented as complete by application path checks.

## Acceptance tests still required

Positive and negative tests must cover malformed evidence, CVSS conflicts, invalid timestamps, invalid hashes, credential URLs, path traversal, symlink traversal, oversized targets, malformed JSON, untrusted tool output, replay-chain tampering, and missing/expired/mismatched authorization. The authorization tests must assert zero child-process creation on denial.

## Current disposition

This document is a source-based threat model, not a penetration test. OS isolation, policy-host enforcement, and the full adversarial test suite remain NOT IMPLEMENTED or NOT RUN as described in the implementation matrix.
