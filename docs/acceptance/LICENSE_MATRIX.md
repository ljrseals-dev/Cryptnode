# License Matrix

**Status:** Target license confirmed; DawChecker license inspected; full dependency and upstream attribution review remains incomplete.

| Repository | License | Decision | Required action |
|---|---|---|---|
| ljrseals-dev/Cryptnode | MIT | Target license confirmed | Preserve target LICENSE |
| ljrseals-dev/DawChecker_Security | Apache-2.0 (LICENSE and pyproject.toml) | License identified; integration compatibility not fully approved | Preserve Apache-2.0 LICENSE and copyright/attribution notices; review upstream hol-guard provenance and all dependency licenses before redistribution |
| ljrseals-dev/Shift-Left | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/apple-cider | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/boy-scouts-agent-audit | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/pentest_agent | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/StackAlign | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/Coding-agent | TODO | NOT RUN | Inspect actual LICENSE and notices |
| ljrseals-dev/bug-tracer | TODO | RESEARCH ONLY | No runtime import or vendoring |
| ljrseals-dev/Offline-first-agent-pipeline | TODO | NOT RUN | Inspect actual LICENSE and notices |

DawChecker direct runtime requirements from pyproject.toml: PyYAML >=6.0, Click >=8.1, Rich >=13.0. Development extras: pytest >=7.0, pytest-cov >=4.0, Ruff >=0.4. These are lower bounds, not a reproducible lock. No SBOM or transitive-license report was generated.

Do not infer a license from a README badge or package metadata alone. Preserve the full upstream LICENSE and required notices if code is ever vendored. Copyleft and non-commercial restrictions require review.
