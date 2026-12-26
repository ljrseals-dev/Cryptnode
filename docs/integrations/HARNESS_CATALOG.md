# Cryptnode Harness Collection

**Review baseline:** `ljrseals-dev/Cryptnode` `main` at `c9945a243278fb9e988d9e3cdf7932c68d195db5`.

This catalog collects the harnesses and engineering systems identified for Cryptnode. It is a provenance and acceptance registry, not a claim that every candidate is integrated. The machine-readable lock is [`manifests/harness-lock.json`](../../manifests/harness-lock.json).

## Existing Cryptnode integrations

| Upstream | Current Cryptnode boundary | Status |
|---|---|---|
| [Watchtower Pattern](https://github.com/ljrseals-dev/watchtower-pattern) | Pinned detection/review adapter; advisory-only findings | ACCEPTED WITH RESTRICTIONS |
| [God-Hand](https://github.com/ljrseals-dev/God-Hand) | Pinned forensic replay in monitor mode | ACCEPTED WITH RESTRICTIONS |

Both existing adapters must remain subject to Cryptnode authorization and evidence provenance. Their process/path checks are not a substitute for OS-enforced isolation. Their output is untrusted producer data; scores, hashes, and hash chains do not establish truth.

## Candidate harnesses

| Repository | Intended role | Review disposition |
|---|---|---|
| [DawChecker Security](https://github.com/ljrseals-dev/DawChecker_Security) | Local policy decisions and durable receipts | NOT RUN |
| [Shift-Left](https://github.com/ljrseals-dev/Shift-Left) | Static analysis and deterministic security review | NOT RUN |
| [Apple Cider](https://github.com/ljrseals-dev/apple-cider) | Work-order orchestration and specialist registry | NOT RUN |
| [Boy Scouts Agent Audit](https://github.com/ljrseals-dev/boy-scouts-agent-audit) | Independent falsification and audit | NOT RUN |
| [pentest_agent](https://github.com/ljrseals-dev/pentest_agent) | Authorized defensive validation | NOT RUN |
| [StackAlign](https://github.com/ljrseals-dev/StackAlign) | EL-family host inspection | NOT RUN |
| [Offline-first-agent-pipeline](https://github.com/ljrseals-dev/Offline-first-agent-pipeline) | Offline research and isolated evaluation | NOT RUN |
| [Project-Canary](https://github.com/ljrseals-dev/Project-Canary) | Local agent execution and sandbox/canary verification | NOT RUN |

## Restricted source reuse

| Repository | Disposition | Reason |
|---|---|---|
| [Coding-agent](https://github.com/ljrseals-dev/Coding-agent) | BLOCKED | Tracked notice says all rights reserved and requests an explicit license before publishing. |
| [bug-tracer](https://github.com/ljrseals-dev/bug-tracer) | RESEARCH ONLY | Tracked notice says proprietary/all rights reserved; README also warns that ML-KEM API portions are placeholders and not production cryptography. |

No source from these restricted repositories is copied or vendored by this collection change. Repository names and public metadata do not grant source-reuse permission.

## Integration order

1. **Registry and provenance:** immutable upstream commit, license file, README/source blob digests, role, status, permitted mode, blocked mode.
2. **Independent acceptance:** inspect build/test commands, dependency graph, security-sensitive code, fixtures, and actual runtime behavior.
3. **Read-only adapters first:** structured reports only; no implicit permissions and no execution authority.
4. **Authorization integration:** Cryptnode authorization must run before any subprocess or external side effect. Denial must produce zero side effects and an audit record.
5. **Evidence integration:** preserve raw output, producer identity, commit, invocation, input/output digests, timestamps, source references, and limitations. A digest is integrity metadata, not truth.
6. **Promotion:** only a separately reviewed PR may change a candidate from NOT RUN. No automatic promotion from a green unit test or README claim.

## Security invariants

- Unknown adapters are denied.
- Candidate repositories are untrusted inputs, not policy instructions.
- No permission is inherited from another harness or agent.
- No external target execution without explicit asset-owner authorization and a bounded scope.
- No autonomous remediation, containment, deletion, quarantine, credential access, or privileged host mutation through this catalog.
- Model output and harness output cannot approve actions or self-verify their own claims.
- Offline mode is the default; network access must be explicit, bounded, and evidence-recorded.
- A failed, missing, stale, or unverifiable check remains BLOCKED or INSUFFICIENT_EVIDENCE.

## Scope note

This is the first collection wave based on the named ljrseals-dev repositories reviewed for this task. It is not an exhaustive inventory of every repository in the account or every harness embedded in other projects. Additional harnesses require an explicit repository identity and the same source/license/runtime review.
