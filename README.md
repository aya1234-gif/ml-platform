# ml-platform: a demo repository for secagent

> **Deliberately vulnerable. Do not deploy, do not reuse its code.** Every key and token in it is **fake**.

The repository of an imaginary data/AI team: a FastAPI service that serves models and lets users write custom tools
for the team's AI agents, a Ray training cluster, MLflow, a Langflow prototyping server and a notebook.
Each problem planted in it reproduces a real, documented incident: see [SCENARIOS.md](SCENARIOS.md).

## What runs here

**Actions > secagent > Run workflow** starts one run of secagent (vendored in `tools/secagent`):

1. **Find**: Semgrep, Bandit, Gitleaks, OSV-Scanner, Trivy and pip-audit scan the repository.
2. **Judge**: Claude reads each code finding with its code and the tool's own explanation.
3. **Rank**: known exploitation (CISA KEV), likelihood (EPSS), exposure, and the days since the fix came out.
4. **Fix**: Claude proposes fixes; a fix is kept only if the same tool and the tests prove it.
5. **Deliver**: the report on the run's page, the findings in the Security tab, the proven fixes as a pull request.

`requirements.txt` lists what the team "runs". It is never installed: one of its pinned versions was a malicious
release, since deleted from PyPI. The tests only need `requirements-test.txt`.
