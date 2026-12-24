# REC-04E — Persisted Advisory Assessment

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04e-persisted-advisory-assessment`  
**Base:** `9085f1aa63f16c802a181ed59833540954486eec`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Purpose

Close the storage-to-assessment gap: a persisted advisory can be correlated against a package/software identity using only its durable evidence metadata and append-only claims.

## Contract

- Evidence records retain typed advisory source metadata: source family, source identifier, advisory ID, source-confidence category, schema/parser versions, ingestion status, and the original license note.
- `correlatePersistedAdvisory` resolves one evidence ID, rebuilds the normalized advisory view from typed metadata and claims linked to that evidence ID, and calls the same pure correlation function used for in-memory ingestion.
- Version-range claims reconstruct source version ranges; derived fixed-version claims are not duplicated as ordinary source claims.
- Correlation output retains source record hash, source URL, parser version, source confidence, identity details, and limitations.
- No raw bytes are fetched or reinterpreted during correlation. Original bytes remain retrievable from the evidence store and are independently hash-checked by `readEvidence`.

## Non-claims

This is a local evidence-to-correlation pipeline, not a vulnerability verdict. Source assertions remain source-reported. It does not authenticate publishers, verify source claims, run package managers, scan hosts, or authorize remediation. Unsupported version schemes remain unknown.
