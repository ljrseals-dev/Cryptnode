# Data Inventory

**Status:** DESIGN TEMPLATE — no operational data stores exist in this foundation scaffold.

| Data class | Source | Sensitivity | Storage policy |
|---|---|---|---|
| Original public source documents | Public feeds/advisories | Public, license-dependent | Preserve immutable bytes and source metadata |
| Normalized vulnerability records | Derived | Public | Link to source evidence; version transformations |
| Provenance records | System | Internal/public metadata | Append-only where practical |
| Asset inventory | User | Confidential | Tenant isolation and explicit retention |
| Defensive validation results | User/tool | Confidential | Scope-bound access and audit |
| AI research sessions | System/user | Internal | Minimize and redact secrets |
| Audit records | System | Internal | Append-only and access-controlled |

External records retain source identifier/URL, acquisition timestamp, publication timestamp when available, original content hash, revision, retrieval method, and license status. Original records remain separate from normalized records. No production database or retention schedule is selected.
