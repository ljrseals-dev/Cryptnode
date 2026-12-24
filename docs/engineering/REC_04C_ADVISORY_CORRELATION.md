# REC-04C — Source-Scoped Advisory Identity Correlation

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04c-advisory-identity-correlation`  
**Base:** `576bd93087be59acae8b6c99f3f1f601da49830c`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Scope

Correlate normalized NVD, OSV, CVE Program JSON 5.x, CISA KEV, and explicitly mapped vendor advisory records with software/package identities. This is source-scoped correlation, not a global vulnerability verdict.

## Rules

- Package names and ecosystems must match exactly for package-level positive matching.
- Vendor/product suffix matches without a vendor or CPE identity are candidate-only and cannot produce a positive affected-version result.
- Exact source-listed versions may match by exact string.
- Only explicitly declared SemVer 2.0 ranges are compared using strict SemVer precedence.
- OSV event sequences are grouped into introduced/fixed/last-affected ranges without flattening separate intervals.
- CVE 5.x `versionType` is preserved as version type, not incorrectly placed in the package ecosystem field.
- CPE criteria can match concrete CPE 2.3 identities; wildcard CPE version criteria remain unknown unless a supported version scheme is explicitly present.
- Unsupported ecosystems, malformed versions, unknown range types, and ambiguous bounds remain unknown.
- A version outside source-declared ranges is not described as safe.

## Non-claims

No universal version semantics are assumed for RPM, Debian, Maven, Go, or vendor-specific formats. No live feed acquisition, source authentication, risk scoring, remediation, or "not vulnerable" certification is added.
