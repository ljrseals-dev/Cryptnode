# REC-04G — Evidence-First Inventory Triage

**Repository:** `ljrseals-dev/Cryptnode`  
**Branch:** `cryptnode/rec-04g-inventory-triage`  
**Base:** `38aecaeded6d010e2c630d17993d5c4e4a296d59`  
**Status:** IMPLEMENTED ON BRANCH — CI PENDING

## Purpose

Connect persisted advisory evidence to an explicitly supplied software inventory and produce traceable human-review findings.

## Inventory boundary

- Accepts caller-supplied normalized inventory snapshots from manual, CycloneDX, SPDX, or CMDB sources.
- Validates entry identity, version fields, timestamps, unique entry IDs, and optional evidence references.
- Computes a canonical SHA-256 inventory snapshot hash.
- Inventory bytes are not yet persisted by this module; callers may link an existing inventory/SBOM evidence ID.
- No host discovery, network scanning, endpoint agent, package-manager query, or local machine inspection is performed.

## Triage behavior

- Verifies the evidence store once, reconstructs persisted advisories once, then evaluates inventory/advisory pairs.
- Omits no-product-match and insufficient-product-evidence pairs.
- Retains source URL, source hash, parser version, source-document path, source confidence, and response metadata.
- Distinguishes product match with unknown version, source-asserted affected range, source-asserted unaffected range, and conflicting source-range assertions.
- Joins CISA KEV catalog membership by CVE ID across sources. A CVE with a matching affected version in another advisory source receives urgent human-review priority when the same CVE is listed in KEV.
- Separates CISA's catalog membership from the distinct `knownRansomwareCampaignUse` field. The latter is stored as `ransomware-campaign-use`, not a generic exploit-status claim.
- Exposes source severity/CVSS assertions without calculating an invented aggregate risk score.

## Decision and intervention boundary

- Every finding is passed through the existing decision gate.
- Publisher/source identity is unverified and independent verification is absent, so triage findings remain `INSUFFICIENT_EVIDENCE`; the triage engine cannot promote them to `SUPPORTED`.
- Recommendations are review plans only: human review, exact-version collection, conflict escalation, or independent confirmation.
- No patching, process execution, configuration change, network action, or remediation authorization occurs.

## Explicit limitations

Inventory completeness, collection method, and freshness are not independently verified. No SBOM parser is added; callers must provide normalized identity entries. No source freshness policy, publisher signature verification, cross-source alias resolution beyond CVE IDs, EPSS aggregation, or automated remediation is included.
