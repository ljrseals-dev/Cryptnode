# REC-04F — Bounded Advisory Source Acquisition

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04f-bounded-advisory-acquisition`  
**Base:** `c0b26c2ad36ee42b6ec780092670eadfbfd389e7`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Fixed public sources

- OSV single-record endpoint: `https://api.osv.dev/v1/vulns/{id}`.
- NVD CVE API 2.0: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE-ID}`.
- CISA KEV JSON catalog: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.

The client does not accept arbitrary URLs. It only issues HTTPS GET requests to these fixed origins.

## Controls

- Redirects rejected; response origin checked.
- Ambient credentials omitted; no cookies or referrer sent.
- Optional NVD API key is sent only in the `apiKey` header and is never stored in evidence metadata or URLs.
- Request timeout and streamed response byte limit.
- JSON content type and UTF-8 validation.
- CVE/OSV identifier validation before network access.
- NVD response must contain exactly one matching CVE record.
- CISA catalog count and duplicate CVE identifiers are checked.
- CISA snapshots retain exact feed bytes, ETag/Last-Modified, response content type, and an indexed source-document path for each normalized entry.
- The selected CISA entry is rechecked against the original snapshot bytes before normalization.
- Acquisition returns ingestion results only. Persistence remains a separate explicit call; no background polling or remediation is started.

## Operational limits

NVD rate limits still apply; callers must serialize requests and use an appropriate API key/rate policy. This client does not implement automatic retries, pagination, delta sync, or scheduling. CISA bulk snapshots should be fetched once and reused while iterating entries, rather than downloading the full feed once per CVE.

## Non-claims

No live acquisition was executed during CI. Tests use injected fetchers and synthetic fixtures. The client does not scan hosts, query customer systems, authenticate advisory publishers, interpret license terms, or authorize remediation.
