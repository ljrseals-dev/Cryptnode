# Tooling Compatibility

**Status:** NOT RUN — adapter compatibility has not been established.

| Tool | Runtime/language observed or expected | Cryptnode status |
|---|---|---|
| DawChecker_Security | Python >=3.10 (previous manifest inspection) | NOT RUN |
| Shift-Left | Python project; inspect current manifest | NOT RUN |
| apple-cider | Python >=3.11 (previous manifest inspection) | NOT RUN |
| boy-scouts-agent-audit | Inspect current manifest | NOT RUN |
| pentest_agent | Python requirements observed | RESTRICTED / NOT RUN |
| StackAlign | Python/Bash-oriented; inspect | NOT RUN |
| Coding-agent | Inspect | NOT RUN |
| bug-tracer | Inspect crypto implementation | RESEARCH ONLY |
| Offline-first-agent-pipeline | Inspect | NOT RUN |

Cryptnode foundation targets Node.js >=22. Cross-runtime adapters should use a narrow versioned process or HTTP boundary; do not import Python packages into the Node runtime. Missing or malformed adapters deny by default.
