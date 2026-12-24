# Watchtower Pattern — Static Architecture and Security Review

**Candidate:** ljrseals-dev/watchtower-pattern  
**Reviewed ref:** main  
**Reviewed commit:** 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5  
**Review stage:** A2/A3 static source inspection — PARTIAL  
**Decision:** NOT ACCEPTED; build/runtime integration remains blocked  
**Execution:** No checkout, build, tests, adversarial execution, or independent validation was performed.

## Evidence inspected

| Resource | Blob SHA |
|---|---|
| harness.py | 2fa12927c1db45928d936703a9ac2bee57618fc5 |
| ai_music_mcp_scanner.py | 37e885d74579474aacee44232ecff2963e359357 |
| clap_audio_scanner.py | 9fe337b6339f8e9c2bc0d54cd1218b2daea9dae1 |
| tests/test_smoke.py | 76bcfd60eb269d74db66b11ca151fa42b3149e00 |
| tests/test_ai_music_mcp.py | 1b343e748f232ee03d133c671d3a1d41d5ce32f9 |
| tests/test_clap_audio.py | f365861cd36a65d3539ae97f0e2e47b99cae6355 |
| .github/workflows/ci.yml | ee0b60d98af3bad3cea1b00268d45c52111a0b8f |
| requirements.txt | ea3109df4fa53d4c0dacf7981d8130a6047f9321 |
| docs/00-threat-model.md | 78dfb395c1e68a947ba24012ca6ddc5152227b81 |
| docs/05-honest-gaps.md | 4c88e9ca66a8ee3e3c840c4655972d58010557cb |

## Findings

### WT-STATIC-001 — File-integrity traversal follows nested symlinks
**Severity:** MEDIUM  
**Evidence:** FileIntegrityAdapter.build_baseline(), FileIntegrityAdapter.scan(), _stat_info(), and _hash_file() in harness.py.

Recursive enumeration uses Path.is_file(), which follows symlink targets. Metadata is read with lstat(), but hashing opens the path normally and follows the link. A nested symlink can therefore cause a scan to read/hash a file outside the operator-selected root. The static source scanner also recursively enumerates files without a resolved-path containment check.

**Required remediation:** Default to not following symlinks; reject symlink roots and nested links or prove resolved targets remain beneath the canonical allowed root. Use no-follow descriptor operations where supported to reduce check/open races. Add outside-root file/directory symlink and replacement-race tests.

### WT-STATIC-002 — Unbounded input and tree processing
**Severity:** MEDIUM  
**Evidence:** cmd_scan() reads input/auth/MCP/audio-call files with whole-file read_text(); file integrity and static scanners recursively enumerate trees and hash files without global file-count, depth, byte, or time budgets. The audio-call scanner caps retained events but receives a fully materialized string. MCP JSONL parsing has no explicit event/byte cap.

**Required remediation:** Enforce configurable hard limits for input bytes, line length, event count, depth, file count, per-file hash bytes, total bytes, and wall-clock time. Return explicit PARTIAL/INCOMPLETE coverage when limits are reached, never CLEAN.

### WT-STATIC-003 — SQLite hash chain is not tamper-proof against a local database writer
**Severity:** MEDIUM  
**Evidence:** AuditLog.append(), AuditLog.verify() in harness.py; docs/05-honest-gaps.md overstates the chain as making the record untamperable.

The chain detects edits that do not also recompute subsequent hashes. A principal able to rewrite the SQLite database can change/delete rows and recompute the chain. No independently protected checkpoint, signature, external append-only store, or protected audit head was observed. This is tamper-evidence under a limited threat model, not tamper-proofness.

**Required remediation:** Correct the documented threat model. If resistance to a privileged local writer is required, add independently protected signed checkpoints or external append-only storage and test rollback/truncation detection.

### WT-STATIC-004 — Baseline JSON lacks strict schema/integrity validation
**Severity:** MEDIUM  
**Evidence:** FileIntegrityAdapter.load_baseline().

The baseline is parsed directly and its files member is trusted without validating schema version, types, digest format, path canonicalization, or unexpected structure. Malformed or hostile data can crash scans or alter comparisons.

**Required remediation:** Validate a strict versioned schema, reject malformed entries, cap size/count, canonicalize paths, and record the baseline artifact hash and acquisition metadata. Treat baseline data as untrusted.

### WT-STATIC-005 — Malformed MCP JSONL is silently discarded
**Severity:** MEDIUM  
**Evidence:** parse_mcp_log() in ai_music_mcp_scanner.py.

If whole-document parsing fails, malformed JSONL lines are ignored. The scanner may return an ordinary empty/partial findings list without exposing discarded records. Cryptnode must not interpret this as a clean scan.

**Required remediation:** Return structured parse diagnostics, preserve a digest of original input, count rejected records, and mark coverage PARTIAL/ERROR when malformed records are discarded. Add malformed-line, invalid-encoding, and oversized-line tests.

### WT-STATIC-006 — WAV/RF64 parser is intentionally incomplete
**Severity:** LOW  
**Evidence:** inspect_wav_header() and scan_wav_file() in clap_audio_scanner.py.

The parser recognizes RF64 magic but uses ordinary 32-bit chunk sizes and does not implement the RF64 ds64 size table. It does not establish complete format/chunk conformance. valid=true means only that shallow bounded checks passed.

**Required remediation:** Label results partial_header_parse/header_observed, not a valid audio file. Add RF64 fixtures and malformed/truncated chunk tests before expanding claims.

### WT-STATIC-007 — Review/report surfaces need output sanitization and privacy controls
**Severity:** LOW / MEDIUM  
**Evidence:** cmd_review(), cmd_report(), and Finding persistence in harness.py.

Reviewer-entered names/rationales and source-derived strings are stored and printed without a visible normalization/redaction layer in the inspected paths. Hostile control characters can mislead terminal output. The inspected code does not establish an application-level encryption or retention policy for local findings and reviewer rationale.

**Required remediation:** Escape terminal control characters; bound/validate reviewer fields; redact secrets and sensitive paths before persistence/export; document filesystem permission and retention expectations.

## Positive observations

- The inspected core and specialized scanners use Python standard-library modules; requirements.txt declares no runtime third-party packages.
- The inspected specialized scanners do not load CLAP plugins, execute plugin binaries, decode PCM, or contact external services.
- CLAP hashing is bounded to 512 MiB and metadata string extraction reads a bounded prefix.
- Audio-call parsing caps retained events at 200,000, although whole-file materialization remains unbounded.
- Findings are consistently described as indicators and flow into human review.
- CI declares Python 3.10, 3.11, and 3.12 and invokes three test scripts plus CLI help; this is configuration, not evidence of passing runs.

## A2/A3 status

| Item | Status |
|---|---|
| Core harness, store, audit log, CLI dispatch | STATICALLY INSPECTED — PARTIAL |
| MCP scanner and parser | STATICALLY INSPECTED — PARTIAL |
| CLAP/WAV scanner | STATICALLY INSPECTED — PARTIAL |
| Existing tests and CI declarations | INSPECTED — NOT EXECUTED |
| Complete documentation and all data flows | NOT RUN |
| Symlink/path traversal adversarial tests | NOT RUN |
| Race, size-limit, parser, SQLite corruption tests | NOT RUN |
| Audit-chain tamper/rewrite tests | NOT RUN |
| Privacy/secret-redaction validation | NOT RUN |
| Independent falsification | NOT RUN |

## Cryptnode integration decision

**Do not implement or enable the production adapter yet.** Keep Watchtower registered as a candidate only. Any future adapter must preserve source identity, source score/tier, raw artifact hash, parse coverage, and limitations; set advisoryOnly=true; and never turn missing/partial/error results into CLEAN or trigger policy/response actions.

Next work: remediate WT-STATIC-001 through WT-STATIC-005 in Watchtower, add adversarial tests, run upstream CI, then repeat A2/A3 with executable evidence. WT-STATIC-006 and WT-STATIC-007 must also be fixed or accepted with explicit restrictions before promotion.

## Execution honesty

**WRITTEN — NOT EXECUTED.** This is a static source review of the pinned commit. No Watchtower code was changed. No build, test, scan, benchmark, SBOM, or independent verification was run.
