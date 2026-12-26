# Harness Collection Review 01

**Target:** `ljrseals-dev/Cryptnode`  
**Base:** `main` @ `c9945a243278fb9e988d9e3cdf7932c68d195db5`  
**Review type:** repository metadata, README, and tracked LICENSE inspection  
**Runtime tests:** NOT RUN  
**Source builds:** NOT RUN  
**Source files copied:** NONE

## Findings

- Cryptnode already contains pinned Watchtower and God-Hand adapters and integration fixture workflows.
- Watchtower's current boundary is advisory-only. Its findings are producer claims; the adapter is not an OS sandbox.
- God-Hand's current boundary is replay/monitor-only. Live eBPF and containment remain disabled.
- DawChecker Security has an Apache-2.0 license file; Shift-Left, Boy Scouts Agent Audit, pentest_agent, StackAlign, Offline-first-agent-pipeline, and Project-Canary have MIT license files; Apple Cider has an Apache-2.0 license file.
- Coding-agent's tracked notice says all rights reserved and asks for an explicit license before publishing. It is blocked from copying/vendoring.
- bug-tracer's tracked notice says proprietary/all rights reserved. It is research-only; its README explicitly warns that parts of the ML-KEM API are placeholders and are not production cryptography.
- Project-Canary's README says fake-model testing only and that its sandbox run has not been tested. It also documents limitations in its ledger anchoring and slot rollback protection. It is not accepted as a production execution boundary.
- Offline-first-agent-pipeline's QEMU/no-network claims are not independently verified by this review.
- The existing Cryptnode integration contract describes authorization, provenance, and audit requirements; the candidate adapters are not implemented by this catalog.

## Provenance

The machine-readable lock records exact upstream commit pins plus the inspected README.md and LICENSE blob SHAs. For Watchtower and God-Hand, the revision is the existing Cryptnode adapter pin. For the remaining candidates, the revision is the upstream `main` commit observed during this review.

## Acceptance decision

This change establishes a first-wave catalog and immutable provenance snapshot only. It does not install, execute, or promote any candidate. No green security status is claimed. Every candidate remains NOT RUN unless explicitly marked otherwise in the registry.

## Required follow-up

- Perform source-level and dependency review for every candidate.
- Validate all license and source-header restrictions before any code reuse.
- Add one adapter at a time, beginning with read-only outputs.
- Keep active penetration testing, privileged host mutation, containment, and agent-generated code execution disabled unless separately authorized, sandboxed, and independently tested.
