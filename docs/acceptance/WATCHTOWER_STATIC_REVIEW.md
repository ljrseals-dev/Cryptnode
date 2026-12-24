# Watchtower Pattern — Static Architecture and Security Review

**Candidate:** `ljrseals-dev/watchtower-pattern`  
**Reviewed ref:** `main`  
**Reviewed commit:** `057289c1d75f5ed2cfd94124aecc8fcb98eee8b5`  
**Review stage:** A2/A3 static source inspection — PARTIAL  
**Decision:** NOT ACCEPTED; build/runtime integration remains blocked  
**Execution:** No checkout, build, tests, adversarial execution, or independent validation was performed.

## Evidence inspected

The following repository resources were fetched and read in this review:

| Resource | Blob SHA |
|---|---|
| `harness.py` | `2fa12927c1db45928d936703a9ac2bee57618fc5` |
| `ai_music_mcp_scanner.py` | `37e885d74579474aacee44232ecff2963e359357` |
| `clap_audio_scanner.py` | `9fe337b6339f8e9c2bc0d54cd1218b2daea9dae1` |
| `tests/test_smoke.py` | `76bcfd60eb269d74db66b11ca151fa42b3149e00` |
| `tests/test_ai_music_mcp.py` | `1b343e748f232ee03d133c671d3a1d41d5ce32f9` |
| `tests/test_clap_audio.py` | `f365861cd36a65d3539ae97f0e2e47b99cae6355` |
| `.github/workflows/ci.yml` | `ee0b60d98af3bad3cea1b00268d45c52111a0b8f` |
| `requirements.txt` | `ea3109df4fa53d4c0dacf7981d8130a6047f9321` |
| `docs/00-threat-model.md` | `78dfb395c1e68a947ba24012ca6ddc5152227b81` |
| `docs/05-honest-gaps.md` | `4c88e9ca66a8ee3e3c840c4655972d58010557cb` |

## Findings

### WT-STATIC-001 — File-integrity traversal follows nested symlinks

**Severity:** MEDIUM  
**Evidence:** `FileIntegrityAdapter.build_baseline()`, `FileIntegrityAdapter.scan()`, `_stat_info()`, and `_hash_file()` in `harness.py`.

Directory enumeration uses recursive traversal and `Path.is_file()`, which follows symlink targets. The code then obtains metadata with `lstat()` but hashes by opening the path normally, which follows the link. A nested symlink can therefore cause the scanner to read and hash a file outside the operator-supplied root. The separate static source scanner also uses `rglob()` and `is_file()` without a resolved-path containment check.

**Required remediation:** Define an explicit symlink policy (default: do not follow); reject symlink roots and nested symlinks or prove every resolved target remains beneath the canonical allowed root. Use descriptor-relative/no-follow operations where supported to close the check/open race. Add tests for file and directory symlinks pointing outside the selected root, including replacement races.

### WT-STATIC-002 — Unbounded file and log input creates local resource-exhaustion risk

**Severity:** MEDIUM  
**Evidence:** `cmd_scan()` reads input/auth/MCP/audio-call files using whole-file `read_text()`; `FileIntegrityAdapter` recursively enumerates trees and hashes files without aggregate file-count, depth, or byte budgets. The MCP JSONL parser has no explicit event/byte cap. The audio-call parser caps retained events but receives an already materialized full string.

**Required remediation:** Add configurable hard limits for input bytes, line length, event count, directory depth, file count, per-file hash bytes, total bytes, and wall-clock time. Return an explicit partial/incomplete status when limits are reached. Never convert a truncated scan into a clean result.

### WT-STATIC-003 — Hash-chained SQLite log is not tamper-proof against a local database writer

**Severity:** MEDIUM  
**Evidence:** `AuditLog.append()`, `AuditLog.verify()` in `harness.py`; `docs/05-honest-gaps.md` describes the hash-chained log as meaning the showing cannot be tampered with.

The chain detects edits that do not also recompute subsequent hashes. A principal able to rewrite the SQLite database can modify/delete entries and recompute the chain. There is no external anchor, signed checkpoint, remote append-only store, or separately protected audit-head in the inspected implementation. The current property is tamper-evidence under a narrower threat model, not tamper-proofness.

**Required remediation:** Correct documentation to state the threat model. If resistance to a privileged local writer is required, add independently protected checkpoints (for example, operator-exported signed checkpoints or external append-only storage) and test rollback/truncation detection. Do not describe the local hash chain as immutable.

### WT-STATIC-004 — Baseline JSON is loaded without schema or integrity validation

**Severity:** MEDIUM  
**Evidence:** `FileIntegrityAdapter.load_baseline()`.

The baseline is parsed directly with `json.loads()` and its `files` member is trusted without checking schema version, types, digest format, path canonicalization, or unexpected structure. Malformed or hostile baseline data can crash a scan or alter the comparisons. Baseline files are not authenticated by the audit chain.

**Required remediation:** Validate a strict versioned schema, reject unknown/malformed entries, cap file count and file size, canonicalize paths, and record the baseline artifact hash and acquisition metadata. Treat baseline content as untrusted input.

### WT-STATIC-005 — Malformed MCP JSONL entries are silently skipped

**Severity:** MEDIUM  
**Evidence:** `parse_mcp_log()` in `ai_music_mcp_scanner.py`.

When whole-document JSON parsing fails, individual malformed JSONL lines are ignored. The scanner can therefore return an ordinary empty/partial findings list without exposing that source records were discarded. Cryptnode must not interpret this as a clean scan.

**Required remediation:** Return structured parse diagnostics (line number, bounded error category, rejected-record count), preserve a digest of the original input, and mark coverage PARTIAL/ERROR whenever malformed records are discarded. Add malformed-line, invalid-encoding, and oversized-line tests.

### WT-STATIC-006 — WAV/RF64 inspection is intentionally incomplete

**Severity:** LOW  
**Evidence:** `inspect_wav_header()` and `scan_wav_file()` in `clap_audio_scanner.py`; project documentation already notes that this is not a complete RIFF/RF64 validator.

The parser recognizes RF64 magic but reads ordinary 32-bit chunk sizes and does not implement the RF64 `ds64` size table. It also does not establish complete format/chunk conformance. A `valid=true` result means only that the bounded header passed the current shallow checks.

**Required remediation:** Keep the result label explicitly limited to `header_observed` or `partial_header_parse`; never call it a valid audio file. Add RF64 fixtures and malformed/truncated chunk tests before expanding claims.

### WT-STATIC-007 — Human review and report surfaces need output-sanitization and privacy controls

**Severity:** LOW / MEDIUM  
**Evidence:** `cmd_review()`, `cmd_report()`, `Finding` persistence in `harness.py`.

Reviewer-entered names/rationales and source-derived strings are stored and printed without a visible normalization/redaction layer in the inspected paths. Control characters in hostile log fields can make terminal output misleading. The local SQLite database stores findings and reviewer rationale without an application-level encryption or retention policy in the inspected code.

**Required remediation:** Escape terminal control characters on all rendered source fields; bound and validate reviewer input; redact secrets and sensitive paths before persistence/export; document local filesystem permission expectations and retention. Do not capture full prompts or credentials by default.

## Positive observations

- The inspected core and specialized scanners use Python standard-library modules; `requirements.txt` declares no runtime third-party packages.
- The inspected specialized scanners do not load CLAP plugins, execute plugin binaries, decode PCM, or contact external services.
- The CLAP scanner bounds binary hashing to 512 MiB and metadata string extraction to a bounded prefix.
- The audio-call scanner caps retained events at 200,000, though whole-file materialization remains unbounded.
- The project consistently frames findings as indicators and retains a human review workflow.
- CI declares Python 3.10, 3.11, and 3.12 and invokes three test scripts plus CLI help. This is workflow configuration, not evidence of passing runs.

## A2/A3 status

| Item | Status |
|---|---|
| Core harness, store, audit log, CLI dispatch | STATICALLY INSPECTED — PARTIAL |
| MCP scanner and parser | STATICALLY INSPECTED — PARTIAL |
| CLAP/WAV scanner | STATICALLY INSPECTED — PARTIAL |
| Existing tests and CI declarations | INSPECTED — NOT EXECUTED |
| Complete docs and all data flows | NOT RUN |
| Symlink/path traversal adversarial tests | NOT RUN |
| Race, size-limit, parser, SQLite corruption tests | NOT RUN |
| Audit-chain tamper/rewrite tests | NOT RUN |
| Privacy/secret-redaction validation | NOT RUN |
| Independent falsification | NOT RUN |

## Cryptnode integration decision

**Do not implement or enable the production adapter yet.** Keep Watchtower as a registered candidate only. The adapter contract must preserve source identity, source score/tier, raw artifact hash, parse coverage, and limitations. It must set `advisoryOnly=true`; it must never turn missing/partial/error results into CLEAN or allow a Watchtower tier to trigger policy or response actions.

Next work: remediate WT-STATIC-001 through WT-STATIC-005 in Watchtower itself, add adversarial tests, run the upstream CI matrix, then repeat A2/A3 with executable evidence. WT-STATIC-006 and WT-STATIC-007 also require closure or explicitly accepted restrictions before production promotion.

## Execution honesty

**WRITTEN — NOT EXECUTED.** This report is a static source review of the pinned commit. No code was changed in Watchtower. No build, test, scan, benchmark, SBOM, or independent verification was run.
