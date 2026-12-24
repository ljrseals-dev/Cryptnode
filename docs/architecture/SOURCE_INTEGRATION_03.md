# Source Integration 03

## Official sources (target)

- CVE: https://www.cve.org/
- NVD: https://nvd.nist.gov/developers/vulnerabilities
- CWE: https://cwe.mitre.org/
- CVSS: https://www.first.org/cvss/
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- EPSS / FIRST API: https://api.first.org/data/v1/epss
- OSV: https://osv.dev/ / https://google.github.io/osv.dev/api/
- GitHub Advisory Database: https://github.com/advisories

## Ingestion contract

The first source-adapter implementation is in `src/intelligence/advisories.ts`.
It exposes pure normalizers for:

- NVD CVE API 2.0 records;
- OSV vulnerability records;
- individual CISA KEV catalog entries;
- CVE Program JSON 5.x records; and
- a deliberately explicit vendor-advisory JSON mapping.

Each adapter accepts an already acquired parsed JSON value, the exact original
UTF-8 JSON bytes, and collector-supplied context. It returns a normalized
advisory plus a defensive copy of the original bytes. The raw SHA-256 is
calculated over those exact bytes. The parser rejects a parsed object that does
not serialize to the supplied raw bytes, non-HTTPS canonical URLs, invalid
timestamps, and missing rights/terms notes.

Source claims remain attributed to their source paths. Severity and CVSS
assertions are not collapsed across sources. OSV event markers are retained as
individual source assertions; this implementation does not infer a complete
range from event ordering. CISA KEV membership is represented separately from
affected-version ranges. An absent product/version range yields `partial`,
not a clean/no-vulnerability result.

## Explicit limitations

- **No live network clients:** adapters do not fetch NVD, OSV, CISA, CVE, or
  vendor endpoints. Acquisition, rate limiting, retry policy, pagination,
  cache management, and source authentication remain separate work.
- **No durable evidence store:** callers must persist original bytes and the
  normalized envelope. Returning a byte copy is not durable retention.
- **No signature verification:** HTTPS URL shape and source labels do not
  authenticate a publisher or prove the record's factual truth.
- **No version-range evaluator:** source-specific version events and CPE
  boundaries are preserved, not interpreted into a universal package matcher.
- **No EPSS, GitHub Advisory Database, or CWE adapter in this increment.**
- Vendor JSON mapping is an explicit local contract, not a claim that all
  vendor feeds share one schema.

## Rights and provenance

Every ingestion call requires a collector-provided canonical HTTPS URL,
retrieval timestamp, and a non-empty license/terms note. Use an explicit
`unknown — review required` value when terms are unresolved; do not imply that
public accessibility grants redistribution rights. The adapter does not fetch
or redistribute feed data.

## Requirements for the next increment

- Deterministic fixture tests for every supported adapter;
- source-specific schema and malformed-input tests;
- immutable persistence of original bytes before normalization is accepted;
- URL allow-lists, redirect/SSRF controls, response limits, timeouts, and
  concurrency limits in any future fetcher;
- source freshness and revision tracking; and
- independent falsification of source-to-normalized-field mappings.

## Current status

**Implemented in this branch:** pure NVD, OSV, CISA KEV, CVE JSON 5.x, and
explicit vendor JSON normalizers; exact-byte SHA-256; source claim attribution;
rights-note requirement; deterministic fixtures.

**Not implemented:** live source fetching, durable storage, signature
verification, cross-source conflict resolution, universal version comparison,
EPSS/GitHub Advisory/CWE adapters, or production readiness.

An URL appearing in documentation does not constitute integration.
