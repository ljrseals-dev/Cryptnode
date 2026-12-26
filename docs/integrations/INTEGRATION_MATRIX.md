# Cryptnode Harness Integration Matrix

The matrix is intentionally conservative. "Candidate" does not mean installed, executed, tested, or accepted.

| Harness | Language / role | License evidence | Cryptnode state | Initial boundary | Blockers before promotion |
|---|---|---|---|---|---|
| Watchtower Pattern | Python; detection/review | MIT LICENSE fetched | Existing adapter; restricted | Advisory-only fixture scans | Independent authorization proof; OS isolation; immutable target snapshot |
| God-Hand | Python; defensive forensic replay | MIT LICENSE fetched | Existing adapter; restricted | Offline replay, monitor-only | Independent authorization proof; OS isolation; live eBPF/containment remain disabled |
| DawChecker Security | Python; policy engine | Apache-2.0 LICENSE fetched | Candidate | Evaluate-only proposal | API/schema mapping, approval trust model, negative tests, receipts |
| Shift-Left | Python; static analysis | MIT LICENSE fetched | Candidate | Read-only repository analysis proposal | Validate rule pack, model boundary, write/heal behavior and output schema |
| Apple Cider | Python; orchestration | Apache-2.0 LICENSE fetched | Candidate | Work-order metadata proposal | Runner isolation, credentials, write scope, independent review and blind replay |
| Boy Scouts Agent Audit | Specification/audit harness | MIT LICENSE fetched | Candidate | Offline falsification proposal | Verify canaries, time anchors, independence and reproducibility |
| pentest_agent | Python; security validation | MIT LICENSE fetched | Candidate | Lab-only planning/report proposal | Prove scope enforcement, subprocess boundaries, tool inventory and no external target by default |
| StackAlign | Bash; EL host inspection | MIT LICENSE fetched | Candidate | Read-only inventory proposal | Verify EL9/10 behavior, no mutating paths, command allowlist and evidence |
| Offline-first-agent-pipeline | Python; research pipeline | MIT LICENSE fetched | Candidate | Offline fixture/evaluation proposal | Independently validate QEMU isolation, network denial, host filesystem boundary and resource caps |
| Project-Canary | Python/C; local agent execution | MIT LICENSE fetched | Candidate | Canary and approval lifecycle review | README says sandbox run not tested; validate Bubblewrap behavior, AgentOS approval binding, ledger durability and rollback |
| Coding-agent | C++20; coding/build agent | All-rights-reserved notice | Blocked | None | Explicit reuse license required; no copying or vendoring |
| bug-tracer | C++20; PQC hardening research | Proprietary/all-rights-reserved notice | Research only | Read-only research reference | Explicit reuse license required; cryptographic implementation not production-ready |

## Provenance rules

- Candidate commit pins in `manifests/harness-lock.json` are the upstream `main` commit observed during this review.
- Watchtower and God-Hand use the existing immutable Cryptnode adapter pins, not a moving `main` reference.
- README and LICENSE blob SHAs identify the exact source files inspected. They are not a complete source-tree digest.
- The registry is a reviewed snapshot; update pins only through a new review and PR.
- Dependency/transitive-license inventory remains separate from the direct upstream LICENSE check.

## Next acceptance stages

1. Run independent static source review at each pinned commit.
2. Record exact build/test commands and outputs; if not executed, mark NOT RUN.
3. Add read-only adapters with explicit input/output schemas and authorization.
4. Add isolated integration fixtures using disposable workspaces.
5. Verify denial paths have zero subprocesses and zero writes.
6. Require reviewer sign-off before any adapter can execute beyond read-only analysis.
