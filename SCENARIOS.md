# Scenarios: real incidents, reproduced

Each scenario is a mistake real teams make, tied to a real, documented incident. All of them show up in one run of
the **secagent** workflow (Actions tab): in the report on the run's page, in the Security tab, and, for those a fix
can prove, in the pull request the run opens.

## 1. A known-exploited AI tool, long past its patch (P0)
- **In the repo:** `langflow==1.2.0` in `requirements.txt`, started on all interfaces in `scripts/start_langflow.sh`.
- **Real incident:** CVE-2025-3248, unauthenticated code execution in Langflow before 1.3.0. CISA added it to its
  Known Exploited Vulnerabilities catalog on 5 May 2025; attackers deployed reverse shells and crypto-miners.
- **secagent shows:** P0, "KNOWN EXPLOITED (CISA KEV) on an exposed service", and the clock:
  "OVERDUE by 6xx days · fix out since 2025-03-31". Later Langflow advisories follow, some with no patch at all.
- **Fix:** the pull request moves the pin to the highest stable release that the advisories name as fixed.

## 2. A malicious release in the requirements: a supply-chain attack (P0)
- **In the repo:** `ultralytics==8.3.41`.
- **Real incident:** in December 2024, ultralytics releases 8.3.41 to 8.3.46 on PyPI carried a crypto-miner
  (PYSEC-2024-154). PyPI deleted them.
- **secagent shows:** P0 "MALICIOUS RELEASE: treat every machine that installed it as compromised": upgrade to
  8.3.47, reinstall from scratch, rotate every secret those machines held.

## 3. A training cluster open to the network, with a flaw that has no patch (P0 / P1)
- **In the repo:** `scripts/start_ray.sh` starts Ray with `--dashboard-host=0.0.0.0`; `ray==2.8.0`.
- **Real incident:** ShadowRay: exposed Ray clusters were hijacked for crypto-mining through CVE-2023-48022, a flaw
  the vendor disputes and never patched (no authentication on the Jobs API), so most scanners stay silent about it.
- **secagent shows:** P0 exposure on `start_ray.sh`; Ray's own flaws move up because the repo exposes Ray; and
  CVE-2023-48022 says "NO PATCH EXISTS: mitigate" (bind to 127.0.0.1, put authentication in front) instead of
  an upgrade that cannot exist.

## 4. A token in a notebook output (P0)
- **In the repo:** `notebooks/train_churn.ipynb` prints its environment; the saved output holds a (fake) Hugging Face token.
- **Real incident:** Lasso Security found 1,681 valid Hugging Face tokens exposed on GitHub and Hugging Face
  (December 2023), some with write access to hundreds of organizations' repositories.
- **secagent shows:** P0 secret, with the token masked everywhere: report, log, Security tab. The fix is a human
  one: revoke, rotate, then remove it from the code and the history.

## 5. An unauthenticated route that runs user code: the Langflow mistake in our own code (P0)
- **In the repo:** `POST /tools/validate` (`api/routes/tools.py`) has no login and calls `validate_tool_code`,
  which `exec`s the submitted function definitions to "check" them. Defining a function runs its decorators and
  default values.
- **Real incident:** the very mistake behind CVE-2025-3248 (scenario 1), in Langflow's own code.
- **secagent shows:** the route analysis traces `POST /tools/validate -> validate -> validate_tool_code -> exec`
  and ranks it P0. It proposes what Langflow's maintainers did: require login on the route, written like the
  project's other routes. It is marked **suggested, not proven**: no test covers the route file, and secagent says
  so instead of claiming a proof.

## 6. Pickled models: a fix has to pass the tests (P2)
- **In the repo:** `api/model_store.py` loads imported models with `pickle.load`.
- **Real incident:** JFrog found about 100 models on Hugging Face able to run code on any machine that loads them (2024).
- **secagent shows:** P2, reachable by logged-in users through `POST /models/{name}/predict`. Claude judges it real
  and tries up to three fixes; each is kept only if Bandit and Semgrep re-run clean **and** `tests/test_model_store.py`
  still passes. In our runs every attempt was rolled back: it broke `test_saved_model_predicts`, or Semgrep still
  flagged pickle. The log lists each attempt and why it failed. The right fix (safetensors or ONNX, signed models) is
  a design decision for a human.
- **Meanwhile, proven:** the model download beside it (`import_model`) accepted any URL scheme, `file://` included.
  Claude's fix accepts only http and https; it passed the re-scan and the tests, so it is in the pull request.

## And what is NOT flagged
`scripts/start_mlflow.sh` binds to 127.0.0.1 behind a proxy: correct, so no exposure finding.
