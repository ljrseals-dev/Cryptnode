# Adapter Contract

Every adapter lives in its own directory and must include PINNED_COMMIT, implementation, tests, and a README describing permissions and limitations.

A pinned commit is a full immutable SHA. No moving branch is accepted. Every adapter declares capabilities and permissions. Policy authorization must be explicit, scope-bound, and time-bounded. The default is dry-run. Missing policy denies. Denial must be proven to produce zero side effects.

Bug-Tracer remains excluded from the runtime dependency graph. Pentest integrations remain disabled by default and require explicit build-time enablement plus owner-approved target scope.
