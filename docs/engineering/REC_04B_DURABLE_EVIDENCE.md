# REC-04B — Durable Evidence Store and Append-Only Claim Events

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04b-durable-evidence-store`  
**Base:** `bd1529180eb2f754624643454065173e54622336`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Storage contract

- Original source bytes are stored content-addressably under `blobs/sha256/<prefix>/<sha256>`.
- Evidence metadata is retained in immutable, numbered event files under `events/`.
- Each event carries a sequence, event ID, timestamp, previous-event hash, and SHA-256 event hash.
- Event files are written to a temporary file, fsynced, atomically renamed, and the containing directory is synced where supported. If the post-rename directory sync fails, the writer is poisoned and must be closed/reopened before further operations.
- Opening a store replays and verifies the full event chain and checks every referenced evidence blob.
- Evidence IDs, claim IDs, and resolution IDs are immutable. Repeating an identical write is idempotent; conflicting reuse is rejected.
- Claims require a previously stored source-evidence ID.
- Claim resolutions append a new event. They never edit or delete the underlying source claims.

## Operational model

This implementation is deliberately single-writer: `EvidenceStore.open()` obtains an exclusive lock held until `close()`. A crashed same-host writer leaves a lock file. `recoverStaleLock()` only removes it when the recorded PID is demonstrably gone and the host matches; remote or live owners fail closed.

## Non-claims

- SHA-256 and a local hash chain detect byte/event changes; they do not prove publisher identity, truth, or non-repudiation.
- This is not a digital-signature system, replicated database, or multi-writer distributed store.
- Directory fsync support is platform-dependent; Windows has a documented best-effort directory-sync fallback.
- Orphan content blobs may remain if a crash occurs after blob persistence but before the evidence event is committed. They are harmless and are not returned as evidence without a verified event.
- No feed acquisition, network access, automated remediation, or AI-generated evidence promotion is added by this milestone.
