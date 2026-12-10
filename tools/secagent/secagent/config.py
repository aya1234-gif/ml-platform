"""Per-project settings: .secagent.toml (Python 3.11+) or .secagent.json, at the repo root. All optional.

    fail_on = "critical"            # critical | high | medium | never
    test_cmd = "python -m pytest -q"
    llm = "auto"                    # auto | off
    llm_fix_tries = 3               # LLM fix attempts per finding; each retry gets the reason of the last rejection
    model = "gpt-oss-20b"
    tools = []                      # only these Find tools (default: all of semgrep, bandit, gitleaks, trivy,
                                    # osv-scanner, pip-audit); a missing one is reported NOT RUN, never clean
    judge_budget = 40               # most code findings the LLM judges per run, worst first; the rest stay UNJUDGED
    tool_timeout = 900              # seconds per tool
    semgrep_config = "p/default"    # registry rules, or a local rules folder (".semgrep/"); "" = secagent's own only
    advisories_file = ""            # offline advisory file (OSV-like JSON)
    images = ["registry.example/app:prod"]   # container images trivy scans for known flaws
    platform = "auto"               # auto | gitlab | github | git  (where fix requests are opened)
    ignore_paths = ["docs/", "examples/"]
    ignore_rules = ["B404", "secagent.exposure.notebook-as-root"]   # a tool's rule id, full or last part

    [exposure]                      # where each dependency runs: internet | untrusted-input | internal | dev-only
    flask = "internet"
    tabulite = { exposure = "dev-only" }

Inline: add "secagent: ignore" in a comment on a line to accept that finding (it stays in the JSON as ignored).
"""
import json
import os

DEFAULTS = {"fail_on": "critical", "test_cmd": "", "llm": "auto", "llm_fix_tries": 3, "model": "", "tools": [],
            "judge_budget": 40, "tool_timeout": 900,
            "semgrep_config": "p/default", "advisories_file": "", "images": [], "platform": "auto", "ignore_paths": [], "ignore_rules": [], "exposure": {}}


def load(root):
    cfg = dict(DEFAULTS)
    toml_p, json_p = os.path.join(root, ".secagent.toml"), os.path.join(root, ".secagent.json")
    data, src = {}, "defaults"
    if os.path.exists(toml_p):
        try:
            import tomllib
        except ImportError:   # Python < 3.11
            try:
                import tomli as tomllib
            except ImportError:
                tomllib = None
        if tomllib:
            data, src = tomllib.load(open(toml_p, "rb")), ".secagent.toml"
        else:
            src = ".secagent.toml ignored (Python < 3.11: pip install tomli, or use .secagent.json)"
    elif os.path.exists(json_p):
        data, src = json.load(open(json_p)), ".secagent.json"
    for k, v in data.items():
        if k in cfg:
            cfg[k] = v
    unknown = sorted(k for k in data if k not in cfg)
    if unknown:   # say so: a misspelt or retired key otherwise changes nothing, silently
        hint = {"engines": "retired: every installed tool runs; choose them with tools = [...]"}
        src += " · IGNORED keys: " + "; ".join(f"{k} ({hint.get(k, 'unknown')})" for k in unknown)
    if cfg["advisories_file"] and not os.path.isabs(cfg["advisories_file"]):
        cfg["advisories_file"] = os.path.join(root, cfg["advisories_file"])
    return cfg, src


def ignored(row, cfg, root):
    f = (row.get("file") or row.get("where", "").split(":")[0]).replace(os.sep, "/")
    if any(f.startswith(p.rstrip("/") + "/") or f == p.rstrip("/") for p in cfg["ignore_paths"]):
        return True
    if row.get("rule") in cfg["ignore_rules"]:
        return True
    line = int(row.get("line") or 0)
    if f and line:
        try:
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                for i, l in enumerate(fh, 1):
                    if i == line:
                        return "secagent: ignore" in l
        except OSError:
            pass
    return False


def split_hits(hits, cfg, root):
    """Hits to keep and hits to report as ignored, decided before judging (an ignored place costs no LLM call).

    ignore_paths are prefixes from the repo root; ignore_rules match a tool's rule id, in full or its last
    dotted part; a "secagent: ignore" comment on the flagged line accepts that finding.
    """
    prefixes = [p.replace(os.sep, "/").rstrip("/") for p in cfg["ignore_paths"]]
    rules = set(cfg["ignore_rules"])
    lines_of = {}
    kept, ignored = [], []
    for h in hits:
        f = h.file.replace(os.sep, "/")
        if any(f == p or f.startswith(p + "/") for p in prefixes):
            ignored.append((h, "ignore_paths"))
            continue
        if h.rule in rules or h.rule.rsplit(".", 1)[-1] in rules:
            ignored.append((h, "ignore_rules"))
            continue
        if f not in lines_of:
            try:
                with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                    lines_of[f] = fh.read().split("\n")
            except OSError:
                lines_of[f] = []
        src = lines_of[f]
        if 1 <= h.line <= len(src) and "secagent: ignore" in src[h.line - 1]:
            ignored.append((h, "inline comment"))
            continue
        kept.append(h)
    return kept, ignored
