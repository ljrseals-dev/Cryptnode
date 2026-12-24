# Baseline Commits

**Status:** Candidate baseline inspection NOT RUN except the Watchtower source identity and current main commit recorded below. A pinned SHA is a reproducibility reference, not acceptance.

| Repository | Branch | Commit SHA | Status |
|---|---|---|---|
| ljrseals-dev/Cryptnode | main | 4c4a6aff2f7aa2d818a6c3af24519c5da4c83e6d | TARGET BASE |
| ljrseals-dev/DawChecker_Security | TODO | TODO | NOT RUN |
| ljrseals-dev/Shift-Left | TODO | TODO | NOT RUN |
| ljrseals-dev/apple-cider | TODO | TODO | NOT RUN |
| ljrseals-dev/boy-scouts-agent-audit | TODO | TODO | NOT RUN |
| ljrseals-dev/pentest_agent | TODO | TODO | NOT RUN |
| ljrseals-dev/StackAlign | TODO | TODO | NOT RUN |
| ljrseals-dev/Coding-agent | TODO | TODO | NOT RUN |
| ljrseals-dev/bug-tracer | TODO | TODO | RESEARCH ONLY |
| ljrseals-dev/Offline-first-agent-pipeline | TODO | TODO | NOT RUN |
| ljrseals-dev/watchtower-pattern | main | 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5 | IDENTITY/PIN RECORDED; A0-A9 NOT RUN |

Watchtower source references inspected: README.md blob 04f576b8c010f5157273911c17e501a02e0c6158; LICENSE blob 43185eb7c89d1834364e317c1ae870c4aa434e77; harness.py blob 2fa12927c1db45928d936703a9ac2bee57618fc5; CI workflow blob ee0b60d98af3bad3cea1b00268d45c52111a0b8f; smoke test blob 76bcfd60eb269d74db66b11ca151fa42b3149e00; MCP test blob 1b343e748f232ee03d133c671d3a1d41d5ce32f9; CLAP/WAV test blob f365861cd36a65d3539ae97f0e2e47b99cae6355.

Every production adapter must pin a full immutable SHA and independently verify that its runtime source matches the recorded pin. A moving branch is not a pin.
