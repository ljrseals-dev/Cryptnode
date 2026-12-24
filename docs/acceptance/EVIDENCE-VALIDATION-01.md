# Evidence Validation Hardening — EVD-01

**Target:** `ljrseals-dev/Cryptnode`  
**Base:** `main` at `ceb51ea35d419708efdc770aff953fa8fa9be980`  
**Branch:** `cryptnode/evidence-validation-hardening-01`  
**Scope:** Runtime structural validation of evidence records received from untrusted sources.

## Changes

- Make `validateEvidenceRecord` accept unknown runtime input and return validation errors without throwing for null, arrays, or primitive payloads.
- Validate required identity/source metadata, HTTP(S) source URLs, timestamp parseability, SHA-256 digest shape, confidence bounds, enumerated fields, string-array fields, and optional metadata types.
- Reject URL user-info credentials.
- Extend Vitest coverage for valid records, malformed records, malformed top-level payloads, credential-bearing URLs, unsupported protocols, and invalid metadata.

## Security and evidence boundary

- Validation establishes structural conformance only. It does not authenticate the publisher, verify a signature, prove factual truth, or independently verify a vulnerability claim.
- A SHA-256 match establishes byte equality against the supplied digest only.
- Conflicting source claims remain preserved by the existing claims module.
- This change does not add network access, subprocess execution, policy authority, or remediation behavior.

## Verification

- Source and tests are committed on the feature branch.
- Local compiler and test execution: **NOT RUN** in this session.
- GitHub Actions build, typecheck, and Vitest results: **PENDING PR CI**.
- Do not merge if any required check is missing or failing.

## Acceptance

1. Build and typecheck pass.
2. All existing tests and new evidence validation tests pass.
3. Malformed payloads produce deterministic validation errors and do not throw.
4. No validation result is represented as source authenticity or factual truth.
