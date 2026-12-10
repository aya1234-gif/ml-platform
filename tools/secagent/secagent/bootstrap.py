"""secagent init and secagent alerts: set up automation in a repo, and alert on denied agent tool calls."""

import argparse
import os
import shutil

from . import forge as FG
from . import gateway as GW
from .workspace import walk

ECOS = {
    "requirements": "pip",
    "Pipfile.lock": "pip",
    "poetry.lock": "pip",
    "pyproject.toml": "pip",
    "package.json": "npm",
    "go.mod": "gomod",
    "Cargo.toml": "cargo",
    "composer.json": "composer",
    "Gemfile": "bundler",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "packages.lock.json": "nuget",
    "Dockerfile": "docker",
}
CODEQL = {
    ".py": "python",
    ".ipynb": "python",
    ".js": "javascript-typescript",
    ".ts": "javascript-typescript",
    ".java": "java-kotlin",
    ".kt": "java-kotlin",
    ".go": "go",
    ".rb": "ruby",
    ".cs": "csharp",
}


def _detect_stack(path):
    ecos, langs = set(), set()
    for p in walk(path):
        b = os.path.basename(p)
        for k, v in ECOS.items():
            if b == k or (
                k == "requirements"
                and b.startswith("requirements")
                and b.endswith(".txt")
            ):
                ecos.add(v)
        langs.add(CODEQL.get(os.path.splitext(b)[1], ""))
    return sorted(ecos), sorted(l for l in langs if l)


def _put(path, rel, text, made):
    d = os.path.join(path, rel)
    if os.path.exists(d):
        made.append(f"  kept existing  {rel}")
        return False
    os.makedirs(os.path.dirname(d) or ".", exist_ok=True)
    with open(d, "w", encoding="utf-8") as fh:
        fh.write(text)
    made.append(f"  created        {rel}")
    return True


def _gitlab_schedule(path, log):
    """Create the nightly pipeline schedule through the GitLab API (token: SECAGENT_GITLAB_TOKEN, scope api)."""
    import json
    import urllib.parse
    import urllib.request

    tok = os.environ.get("SECAGENT_GITLAB_TOKEN")
    url = FG.remote_url(path)
    if not tok or not url:
        log(
            "  schedule: set SECAGENT_GITLAB_TOKEN (scope api) and an origin remote, or create it in CI/CD > Schedules"
        )
        return 1
    host, proj = FG.split_remote(url)
    api = os.environ.get("CI_API_V4_URL") or f"https://{host}/api/v4"
    proj = os.environ.get("CI_PROJECT_PATH") or proj
    body = {
        "description": "secagent nightly: live advisories + fix merge request",
        "ref": FG.default_branch(path),
        "cron": "0 5 * * *",
        "cron_timezone": "Africa/Casablanca",
        "active": True,
    }
    req = urllib.request.Request(
        f"{api}/projects/{urllib.parse.quote(proj, safe='')}/pipeline_schedules",
        data=json.dumps(body).encode(),
        method="POST",
        headers={"PRIVATE-TOKEN": tok, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            log(
                f"  schedule:      nightly pipeline created (id {json.load(r).get('id')}, 05:00 Africa/Casablanca)"
            )
            return 0
    except Exception as e:  # noqa: BLE001
        log(f"  schedule: NOT created ({e}); create it in CI/CD > Schedules")
        return 1


def cmd_init(argv):
    ap = argparse.ArgumentParser(
        prog="secagent init",
        description="Set up the automation once; then nothing runs by hand.",
    )
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument(
        "--platform", choices=["auto", "gitlab", "github", "both"], default="auto"
    )
    ap.add_argument(
        "--pip",
        default="",
        help='how CI installs secagent, e.g. "secagent[tls] @ git+https://gitlab.example/sec/secagent.git"',
    )
    ap.add_argument(
        "--schedule",
        action="store_true",
        help="GitLab: create the nightly pipeline schedule via the API",
    )
    a = ap.parse_args(argv)
    path = os.path.abspath(a.path)
    tpl = os.path.join(os.path.dirname(__file__), "templates")

    def read(n):
        with open(os.path.join(tpl, n), encoding="utf-8") as fh:
            return fh.read()

    plat = a.platform
    if plat == "auto":
        plat = FG.detect(path) if os.path.isdir(os.path.join(path, ".git")) else "both"
        plat = "both" if plat == "git" else plat
    ecos, langs = _detect_stack(path)
    made = []
    _put(
        path,
        ".secagent.toml",
        read("secagent.toml").replace(
            'platform = "auto"', f'platform = "{plat if plat != "both" else "auto"}"'
        ),
        made,
    )
    if plat in ("gitlab", "both"):
        y = read("gitlab-ci.yml")
        if a.pip:
            y = y.replace(
                '"secagent[tls] @ git+${CI_SERVER_URL}/__SECAGENT_REPO__.git"',
                f'"{a.pip}"',
            )
        _put(path, ".gitlab/secagent.gitlab-ci.yml", y, made)
        _put(path, "renovate.json", read("renovate.json"), made)
    if plat in ("github", "both"):
        y = read("github-workflow.yml").replace(
            "__SECAGENT_PIP__",
            a.pip or "secagent[tls] @ git+https://github.com/<org>/secagent.git",
        )
        if langs:
            y = y.replace("__CODEQL_LANGS__", ", ".join(langs))
        else:
            y = y[: y.index("  codeql:")].rstrip() + "\n"
        _put(path, ".github/workflows/secagent.yml", y, made)
        dep = ["version: 2", "updates:"]
        for e in (ecos or ["pip"]) + ["github-actions"]:
            dep += [
                f'  - package-ecosystem: "{e}"',
                '    directory: "/"',
                "    schedule: { interval: daily }",
                "    labels: [dependencies]",
                "    open-pull-requests-limit: 5",
            ]
        _put(path, ".github/dependabot.yml", "\n".join(dep) + "\n", made)
    pc = ".pre-commit-config.yaml"
    if not _put(path, pc, read("pre-commit-config.yaml"), made):
        _put(
            path,
            ".pre-commit-config.secagent.yaml",
            read("pre-commit-config.yaml"),
            made,
        )
        made.append(
            "                 -> merge its hooks into your .pre-commit-config.yaml"
        )
    gi = os.path.join(path, ".gitignore")
    lines = []
    if os.path.exists(gi):
        with open(gi, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    if ".secagent/" not in lines:
        with open(gi, "a") as fh:
            fh.write(("\n" if lines and lines[-1] else "") + ".secagent/\n")
        made.append("  updated        .gitignore (.secagent/)")
    if os.path.isdir(os.path.join(path, ".git")) and shutil.which("pre-commit"):
        r = __import__("subprocess").run(
            ["pre-commit", "install"], cwd=path, capture_output=True, text=True
        )
        made.append(
            "  pre-commit     hooks installed in this clone"
            if r.returncode == 0
            else "  pre-commit     install failed: " + r.stderr.strip()[-100:]
        )
    else:
        made.append(
            "  pre-commit     run once per clone: pip install pre-commit && pre-commit install"
        )
    print(
        f"secagent init · platform: {plat} · ecosystems: {', '.join(ecos) or 'none found'} · CodeQL: {', '.join(langs) or 'n/a'}"
    )
    print("\n".join(made))
    code = (
        _gitlab_schedule(path, print)
        if a.schedule and plat in ("gitlab", "both")
        else 0
    )
    print("\nNext:")
    if plat in ("gitlab", "both"):
        print(
            "  GitLab  add to .gitlab-ci.yml:  include: { local: '.gitlab/secagent.gitlab-ci.yml' }"
        )
        print(
            "          CI/CD variables: SECAGENT_GITLAB_TOKEN (+ OCP_LLM_KEY, RENOVATE_TOKEN) · nightly schedule: secagent init --schedule"
        )
    if plat in ("github", "both"):
        print(
            "  GitHub  commit .github/ · optional secret OCP_LLM_KEY or ANTHROPIC_API_KEY · Dependabot starts by itself"
        )
    print(
        "  Then commit. From now on it runs on every commit, every merge request, and every night."
    )
    return code


def cmd_alerts(argv):
    ap = argparse.ArgumentParser(
        prog="secagent alerts",
        description="Alert on denied agent tool calls from a gateway trace.",
    )
    ap.add_argument("trace")
    ap.add_argument("--since-hours", type=float, default=24)
    ap.add_argument(
        "--webhook",
        help="POST the alert here (Teams/Slack/Mattermost incoming webhook); or SECAGENT_ALERT_WEBHOOK",
    )
    a = ap.parse_args(argv)
    return GW.alerts(a.trace, a.since_hours, a.webhook)
