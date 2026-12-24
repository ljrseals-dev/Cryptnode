# REC-04D — Advisory Evidence Persistence

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04d-advisory-evidence-persistence`  
**Base:** `482030ca388f076ebe0ead8e355081adfdb4eaaf`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Contract

- `persistAdvisoryIngestion` accepts an already-normalized ingestion result; it performs no network access.
- The exact original bytes are committed to the content-addressed evidence store before any source claims are appended.
- Evidence IDs are deterministic for source identifier, advisory ID, raw-record hash, and acquisition time.
- Claim IDs are deterministic for evidence ID, source path, claim kind, and value. A retry after partial failure is idempotent.
- Each source claim links to its durable evidence ID, publisher, source path, and retrieval timestamp. Normalized version ranges are also appended as `version-range` claims, with a separate `fixed-version` claim for explicit fixed/exclusive-upper boundaries.
- Source claims remain `source-reported`; persistence does not independently verify their truth.
- Retrieval method is supplied by the collector or retained as `unknown`.
- License status remains `unknown` unless a separate rights-review workflow updates it. Free-text license notes are retained as limitations.
- Numeric evidence confidence remains 0.0 until a separately calibrated policy supplies it; source-confidence category is retained in the limitations and normalized advisory.
- CVE IDs are indexed in relatedCves only when the advisory ID matches the CVE identifier grammar.

## Partial failure

The evidence event is written before claims. If a later claim append fails, the evidence and any earlier claims remain append-only. Re-running the same ingestion result is safe because the IDs are deterministic. No rollback or source-claim deletion is attempted.

## Non-claims

This does not acquire feeds, authenticate publishers, infer legal permissions, promote claims to independently verified, assign exploit probability, or authorize remediation.
