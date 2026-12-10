# secagent

secagent orchestrates security tools and an LLM. It does not scan by itself.

1. **Find**: proven tools scan the repository and write SARIF: Semgrep (with secagent's own rule pack), Bandit, Gitleaks, Trivy, OSV-Scanner and pip-audit. Their results are merged so that each place in the code is one finding.
2. **Judge**: an LLM reads each code finding with its surrounding code and the tool's rule documentation, and answers REAL or FALSE_ALARM. Secrets, exposed servers, agent settings and image flaws are facts and are not judged.
3. **Rank**: secagent sets the priority from known exploitation (KEV), exploit probability (EPSS), exposure (including HTTP routes that reach the code without login) and the clock since the fix was released.
4. **Fix**: the tool's own autofix runs first, then the LLM. A fix is kept only if re-running the **same tool** no longer reports the flaw and the project's tests still pass.
5. **Deliver**: a report, a merge or pull request with the proven fixes, and alerts.

## Install

```bash
python -m venv .venv
.venv/bin/python -m pip install "./secagent[tls]"
sh secagent/templates/install-engines.sh      # Linux: the pinned tools. Or use the Docker image, every tool inside.
```

A tool that is not installed is reported as **NOT RUN**, on screen, on stderr and in the report. It is never skipped quietly.

LLM keys are read from environment variables only: `ANTHROPIC_API_KEY`, or an OpenAI-compatible gateway with `OPENAI_BASE_URL` and `OPENAI_API_KEY`. Without a key, nothing is judged: code findings stay **UNJUDGED** at the tool's severity, and only route fixes and dependency pin bumps are proposed.

## Use

```bash
secagent .                        # find + judge + rank, reports in .secagent/
secagent . --online               # + CISA KEV, FIRST EPSS and fix release dates (and OSV.dev if no dependency tool ran)
secagent . --fix                  # + fixes, kept only if proven -> .secagent/fixes.patch (suggestions.patch if no test covers them)
secagent . --online --mr          # + opens a merge request (GitLab) or pull request (GitHub) with the proven fixes
secagent . --tools gitleaks       # only some tools
secagent init                     # writes the CI pipeline, pre-commit hooks and config for this repo
secagent alerts trace.jsonl --webhook URL   # runtime: alert on blocked agent actions
```

Apply fixes by hand with `git apply --unidiff-zero .secagent/fixes.patch`, or merge the MR after review. (A patch never quotes a line holding a secret, even as context; `--unidiff-zero` lets such a patch apply.)

## What it checks, and with which tool

| Area | Tool | Notes |
|---|---|---|
| Code | Semgrep (`p/default` or your rules), Bandit | judged by the LLM; route reachability for FastAPI, Starlette and Flask |
| Secrets | Gitleaks, Bandit, secagent's rules for MCP settings | masked everywhere; a secret line never reaches the LLM or a patch |
| Exposed servers | secagent's Semgrep rules | Jupyter, MLflow, Ray dashboard, Langflow on `0.0.0.0`; raises that package's dependency priority |
| Agent and MCP settings | secagent's Semgrep rules | unpinned servers, secrets in env, whole-home access, approvals bypassed |
| Config and IaC | Trivy | Dockerfiles, Kubernetes, Terraform |
| Images | Trivy | the images listed in `images` |
| Dependencies | OSV-Scanner, pip-audit, or an advisories file | one advisory per flaw across tools; pulled, malicious and unpatched releases are named |

A code finding reached from an HTTP route **without authentication** becomes P0. The fix proposed is the one maintainers usually ship: require authentication on the route, written the way the project's other routes already do it.

## Priorities

| Priority | When | Deadline from patch release |
|---|---|---|
| P0 | malicious release · known exploited on an exposed service · dangerous call reachable without login | 24 h |
| P1 | known exploited, internal · critical · pulled release · no patch on an exposed service | 72 h |
| P2 | other deployed flaws | 14 days |
| P3 | dev-only or not reachable | next cycle |

Exposure per package goes in `.secagent.json` (or `.secagent.toml`): `"exposure": {"flask": "internet", "jupyter": "dev-only"}`.

## Config (`.secagent.json` or `.secagent.toml`, all optional)

`fail_on`, `test_cmd`, `llm`, `model`, `llm_fix_tries` (default 3; each retry receives the reason the last fix was rejected), `tools`, `judge_budget` (default 40 judge calls, worst findings first), `tool_timeout`, `semgrep_config` (`""` means secagent's own rule pack only), `advisories_file`, `images`, `platform`, `ignore_paths`, `ignore_rules`, `exposure`.

Add `secagent: ignore` in a comment to accept one finding. Ignored findings are not judged, but they stay in `report.json` and their secrets stay masked. An unknown or retired key (such as `engines`) is shown as IGNORED in the run header.

## Tests

```bash
python -m pytest -q        # the end-to-end tests need semgrep, bandit and gitleaks; they skip without them
```
