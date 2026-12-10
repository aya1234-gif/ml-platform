"""secagent command line: an orchestrator between security tools and an LLM.

    secagent [PATH]                    find (tools) · judge (LLM) · rank · report (read-only)
    secagent [PATH] --fix              + fixes, kept only when proven (fixes.patch / suggestions.patch)
    secagent [PATH] --fix --mr         + open a merge request (GitLab) / pull request (GitHub) with them
    secagent [PATH] --online           + KEV, EPSS and fix-release dates (and OSV.dev when no dependency tool ran)
    secagent init [PATH]               automate it: CI job, pre-commit hooks, Dependabot/Renovate, config
    secagent alerts TRACE.jsonl        denied agent tool calls (from secagent.gateway) -> alert, exit 1

Exit codes: 0 ok · 1 open findings at or above fail_on · 2 usage or internal error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import warnings
from types import SimpleNamespace

from . import __version__, bootstrap, sarif
from . import advisories as ADV
from . import config as CFG
from . import deps as D
from . import fix as FIX
from . import forge as FG
from . import judge as J
from . import outputs as O
from . import rank as RK
from . import routes as R
from . import tools as T
from . import workspace as W
from .finding import UNJUDGED, Finding
from .llm import LLM

DEP_TOOLS = ("osv-scanner", "pip-audit")


def colors(on: bool) -> dict[str, str]:
    """ANSI colour codes, or empty strings when colour is off."""
    c = {
        "r": "\033[31m",
        "g": "\033[32m",
        "y": "\033[33m",
        "b": "\033[34m",
        "d": "\033[2m",
        "x": "\033[0m",
    }
    return c if on else {k: "" for k in c}


def parse_args(argv: list[str]) -> argparse.Namespace:
    """The scan command's options."""
    ap = argparse.ArgumentParser(
        prog="secagent",
        description="Security agent: tools find, an LLM judges, we rank, fixes are proven.",
    )
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument(
        "--fix", action="store_true", help="propose fixes; keep only the proven ones"
    )
    ap.add_argument(
        "--mr",
        "--pr",
        dest="mr",
        action="store_true",
        help="open a merge request (GitLab) or pull request (GitHub) with the proven fixes (implies --fix)",
    )
    ap.add_argument(
        "--mr-dry-run",
        "--pr-dry-run",
        dest="mr_dry_run",
        action="store_true",
        help="prepare the fix branch locally without pushing",
    )
    ap.add_argument(
        "--platform",
        choices=["auto", "gitlab", "github", "git"],
        help="where to open it (default: detect)",
    )
    ap.add_argument(
        "--online",
        action="store_true",
        help="add CISA KEV, FIRST EPSS and fix-release dates",
    )
    ap.add_argument(
        "--test-cmd",
        help='command that runs your tests, e.g. "python -m pytest -q" or "npm test"',
    )
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "never"])
    ap.add_argument(
        "--llm",
        choices=["auto", "off"],
        help="off: no judge, code findings stay UNJUDGED",
    )
    ap.add_argument("--model")
    ap.add_argument(
        "--tools",
        "--engines",
        dest="tools",
        help=f"only these tools, comma-separated (default: all of {', '.join(T.TOOLS)})",
    )
    ap.add_argument(
        "--judge-budget", type=int, help="most LLM judge calls per run (default 40)"
    )
    ap.add_argument("--out", help="output folder (default: <path>/.secagent)")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"secagent {__version__}")
    return ap.parse_args(argv)


def tool_options(cfg: dict) -> T.Options:
    """How the tools run, from the config: an empty semgrep_config means our local rule pack only."""
    sc = cfg["semgrep_config"]
    configs = tuple(c for c in ([sc] if isinstance(sc, str) else sc) if c)
    return T.Options(
        semgrep_configs=configs,
        timeout=int(cfg["tool_timeout"]),
        images=tuple(cfg["images"]),
    )


def selected_tools(flag: str | None, cfg: dict) -> tuple[str, ...]:
    """The tools to run; an unknown name is a usage error, never silently dropped."""
    names = [x.strip() for x in flag.split(",")] if flag else list(cfg["tools"])
    names = [n for n in names if n] or list(T.TOOLS)
    unknown = [n for n in names if n not in T.TOOLS]
    if unknown:
        raise ValueError(
            f"unknown tool(s): {', '.join(unknown)} (known: {', '.join(T.TOOLS)})"
        )
    return tuple(n for n in T.TOOLS if n in names)


def find(root: str, opts: T.Options, only: tuple[str, ...]):
    """Run the tools into a private temporary folder; their hits and the dependency tools' documents.

    Raw tool output holds unmasked secrets, so it never lands in the repo or the report folder.
    """
    with tempfile.TemporaryDirectory(prefix="secagent-raw-") as raw:
        runs = T.run_tools(root, raw, opts, only=only)
        if "trivy" in only and opts.images:
            runs += T.run_images(opts.images, raw, opts)
        hits, problems = T.collect(runs, root, opts.excludes)
        docs = {t: None for t in DEP_TOOLS}
        for run in runs:
            if run.tool in DEP_TOOLS and run.ok:
                try:
                    with open(run.output, encoding="utf-8") as fh:
                        docs[run.tool] = json.load(fh)
                except (OSError, ValueError) as exc:
                    problems.append(
                        f"{run.tool}: output not readable ({type(exc).__name__})"
                    )
    return runs, hits, problems, docs


def split(hits: list, cfg: dict, root: str):
    """Hits kept, hits ignored by config (masked like the rest), and every secret line.

    Secret lines come from all hits, ignored ones included: ignoring a secret accepts the finding,
    it never sends that line to the LLM or into a patch.
    """
    everything = sarif.merge(hits)
    masked = {
        (h.tool, h.rule, h.file, h.line, h.end_line): h
        for f in everything
        for h in f.hits
    }
    kept, ignored = CFG.split_hits(hits, cfg, root)
    ignored = [
        (masked.get((h.tool, h.rule, h.file, h.line, h.end_line), h), why)
        for h, why in ignored
    ]
    return kept, ignored, J.secret_lines(everything)


def rows_of(findings: list[Finding], ignored: list, drows: list[dict]) -> list[dict]:
    """Every report row, worst first."""
    return RK.sort_rows(
        [RK.finding_row(f) for f in findings]
        + [RK.ignored_row(h, why) for h, why in ignored]
        + drows
    )


def top_per_area(rows: list[dict], log, c: dict) -> None:
    """The most urgent open row of each area."""
    seen: set = set()
    for r in [
        r for r in RK.visible(rows) if not (r["area"] in seen or seen.add(r["area"]))
    ][:6]:
        col = c["r"] if r["prio"] == "P0" else c["y"] if r["prio"] == "P1" else ""
        log(
            f"      {col}{r['prio']}{c['x']} {r['area']:8s} {r['where'][:52]:52s} {r['clock']}"
        )


def reach(root: str, findings: list[Finding]) -> tuple[list[Finding], dict]:
    """Which HTTP routes reach each code finding the judge did not dismiss (public, behind login, none)."""
    cands = [
        f for f in findings if f.area == "CODE" and f.verdict in ("REAL", UNJUDGED)
    ]
    shims = [SimpleNamespace(file=f.file, line=f.line, extra={}) for f in cands]
    info = R.analyze(root, shims)
    found = {id(f): s.extra for f, s in zip(cands, shims) if s.extra}
    out = [
        f.with_(extra={**f.extra, **found[id(f)]}) if id(f) in found else f
        for f in findings
    ]
    return out, info


def dependency_rows(
    root: str, cfg: dict, docs: dict, findings: list[Finding], online: bool
):
    """Advisory rows, ranked with the exposure the config states plus what the repo itself exposes."""
    pins = D.inventory(root, W.walk)
    advs, label, notes = ADV.gather(root, cfg, docs, pins, online)
    rows = D.locate(D.rows(advs, RK.exposure(findings, cfg["exposure"])), pins, root)
    rows = [
        {**r, "status": "ignored"} if CFG.ignored(r, cfg, root) else r for r in rows
    ]
    return rows, pins, advs, label, notes


def _cleared(row: dict, targets: dict) -> bool:
    """True when the bumped pin reaches this advisory's stable fix."""
    name, _cur, fix, _eco = row.get("upgrade") or (None, None, None, None)
    if (
        not name
        or not fix
        or fix == "?"
        or D.is_pre(fix)
        or name.lower() not in targets
    ):
        return False
    return D.vkey(fix) <= D.vkey(targets[name.lower()][1])


def fix_stage(root, cfg, findings, drows, llm, opts, test_cmd, out, log, c, secret_at):
    """Proven code fixes and pin bumps; the updated findings, dependency rows and patch files written."""
    log(
        "[4/5] FIX + PROVE    kept only if: syntax ok · the same tool re-run is clean · no test broken"
    )
    report = FIX.fix_all(
        root,
        findings,
        llm,
        rescan=FIX.tool_rescan(opts),
        test_cmd=test_cmd or "",
        tries=int(cfg["llm_fix_tries"]),
        log=lambda s: log("      " + s),
        secret_at=secret_at,
    )
    ups = [r["upgrade"] for r in drows if RK.is_open(r) and r["prio"] in ("P0", "P1")]
    pins_diff = FIX.bump_pins(root, ups)
    targets = FIX.pin_targets(ups)
    if pins_diff:
        n = sum(
            1
            for ln in pins_diff.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        )
        log(
            f"      {c['g']}↑{c['x']} {n} dependency pin(s) bumped to the smallest fixed version; "
            "proof = the MR pipeline"
        )
        drows = [
            {**r, "status": "pin bumped (verify in MR pipeline)"}
            if RK.is_open(r) and r["prio"] in ("P0", "P1") and _cleared(r, targets)
            else r
            for r in drows
        ]
    patches = []
    if report.proven_diff or pins_diff:
        O._write(os.path.join(out, "fixes.patch"), report.proven_diff + pins_diff)
        patches.append("fixes.patch")
    if report.suggested_diff:
        O._write(os.path.join(out, "suggestions.patch"), report.suggested_diff)
        patches.append("suggestions.patch")
    return report.findings, drows, report.proven_diff + pins_diff, patches


def open_request(root, a, cfg, rows, diff) -> str:
    """Open the merge/pull request with the proven fixes; a sentence saying what happened."""
    n = sum(1 for r in rows if r.get("status", "").startswith(("fixed", "pin bumped")))
    desc = (
        f"secagent {__version__} proposes {n} security fix(es).\n\n"
        "Each code fix passed a syntax check, a re-run of the tool that found the flaw, and the tests. "
        "Dependency pins move to the smallest fixed version: this pipeline is their proof.\n\n"
        "Full report: see the job artifacts (report.md)."
    )
    try:
        return FG.propose(
            root,
            diff,
            f"security: {n} fix(es) proposed by secagent",
            desc,
            platform=a.platform or cfg["platform"],
            dry_run=a.mr_dry_run,
        )
    # the report is already written: say why the request is missing, whatever went wrong
    except Exception as e:  # noqa: BLE001
        return f"merge request NOT opened: {e}"


def main(argv: list[str] | None = None) -> int:
    """Run one scan (or the init / alerts subcommands); the process exit code."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["init"]:
        return bootstrap.cmd_init(argv[1:])
    if argv[:1] == ["alerts"]:
        return bootstrap.cmd_alerts(argv[1:])
    a = parse_args(argv)
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(f"secagent: not a folder: {root}", file=sys.stderr)
        return 2
    cfg, cfg_src = CFG.load(root)
    try:
        only = selected_tools(a.tools, cfg)
    except ValueError as e:
        print(f"secagent: {e}", file=sys.stderr)
        return 2
    opts = tool_options(cfg)
    fail_on = a.fail_on or cfg["fail_on"]
    test_cmd = a.test_cmd or cfg["test_cmd"] or None
    budget = a.judge_budget if a.judge_budget is not None else int(cfg["judge_budget"])
    out = os.path.abspath(a.out or os.path.join(root, ".secagent"))
    os.makedirs(out, exist_ok=True)
    c = colors(
        sys.stdout.isatty() and not a.no_color and not os.environ.get("NO_COLOR")
    )
    log = (lambda *x, **k: None) if a.quiet else print
    llm = LLM(a.llm or cfg["llm"], a.model or cfg["model"] or None)
    warnings.filterwarnings(
        "ignore", category=SyntaxWarning
    )  # third-party code with old escape sequences
    t0 = time.time()
    log(
        f"{c['b']}secagent {__version__}{c['x']}  {os.path.basename(root)}   "
        f"{c['d']}judge: {llm.label} · config: {cfg_src}{c['x']}\n"
    )

    # 1 FIND: the tools, into a private temp folder --------------------------------------------
    runs, hits, problems, docs = find(root, opts, only)
    kept, ignored, secret_at = split(hits, cfg, root)
    findings = sarif.merge(kept)
    log(
        f"[1/5] FIND           {len(hits)} tool hits -> {len(findings)} places in the code"
        + (f" ({len(ignored)} ignored by config)" if ignored else "")
    )
    for line in T.summary(runs):
        log(f"                     {c['y'] if 'NOT RUN' in line else ''}{line}{c['x']}")

    # 2 JUDGE: the LLM, code findings only -------------------------------------------------------
    findings = J.judge_all(findings, root, llm, budget, secret_at)
    findings, info = reach(root, findings)
    verdicts = [f.verdict for f in findings if f.area == "CODE"]
    log(
        f"[2/5] JUDGE          code: {verdicts.count('REAL')} real · {verdicts.count('FALSE_ALARM')} false alarms "
        f"· {verdicts.count(UNJUDGED)} unjudged · other areas are facts"
    )
    if info.get("routes"):
        pub = [f for f in findings if f.extra.get("reach") == "public"]
        log(
            f"                     routes: {info['routes']} HTTP routes ({info['public']} without login) -> "
            f"{c['r']}{len(pub)} finding(s) reachable without login{c['x']}"
        )

    # 3 RANK: our priority, dependencies included ------------------------------------------------
    drows, pins, advs, dep_src, notes = dependency_rows(
        root, cfg, docs, findings, a.online
    )
    by = {
        p: sum(1 for r in drows if r["prio"] == p and RK.is_open(r)) for p in RK.ORDER
    }
    log(
        f"[3/5] RANK           dependencies: {len(pins)} pinned · {len(advs)} advisories ({dep_src}) -> "
        f"{c['r']}P0 {by['P0']}{c['x']} · P1 {by['P1']} · P2 {by['P2']} · P3 {by['P3']}"
    )
    for n in notes:
        log(f"                     {c['y']}{n}{c['x']}")
    top_per_area(rows_of(findings, ignored, drows), log, c)

    # 4 FIX ----------------------------------------------------------------------------------------
    diff, patches = "", []
    if a.fix or a.mr or a.mr_dry_run:
        findings, drows, diff, patches = fix_stage(
            root, cfg, findings, drows, llm, opts, test_cmd, out, log, c, secret_at
        )
    else:
        log("[4/5] FIX            skipped (add --fix)")

    rows = rows_of(findings, ignored, drows)

    # 5 DELIVER ------------------------------------------------------------------------------------
    missing = T.not_run(runs)
    meta = {
        "repo": os.path.basename(root),
        "judge": llm.label + (f" (failed: {llm.last_error})" if llm.failures else ""),
        "deps": dep_src,
        "tools": " · ".join(T.summary(runs)),
        "tools_not_run": [r.tool for r in missing],
        "notes": notes + problems,
        "seconds": time.time() - t0,
        "config": cfg_src,
    }
    shown = RK.visible(rows)
    O.markdown(os.path.join(out, "report.md"), meta, shown, patches)
    O.as_json(os.path.join(out, "report.json"), meta, rows)
    O.sarif(os.path.join(out, "report.sarif"), shown)
    O.gitlab_sast(os.path.join(out, "gl-sast-report.json"), shown, t0, time.time())
    mr_msg = (
        open_request(root, a, cfg, rows, diff)
        if (a.mr or a.mr_dry_run) and diff
        else ""
    )
    return deliver(
        rows, fail_on, out, patches, mr_msg, missing, problems, llm, a.quiet, c
    )


def deliver(
    rows, fail_on, out, patches, mr_msg, missing, problems, llm, quiet, c
) -> int:
    """Say where everything is and what was not checked; the exit code."""
    open_rows = [r for r in rows if RK.is_open(r)]
    worst = min((RK.SEV_RANK[r["sev"]] for r in open_rows), default=9)
    fail = fail_on != "never" and worst <= RK.SEV_RANK[fail_on]
    rel = os.path.relpath(out)
    if not quiet:
        print(
            f"[5/5] DELIVER        {rel}/report.md · report.json · report.sarif · gl-sast-report.json"
            + (
                f"\n      patches: {', '.join(f'{rel}/{p}' for p in patches)}"
                if patches
                else ""
            )
            + (f"\n      fix request: {mr_msg}" if mr_msg else "")
            + (f"\n      LLM calls: {llm.calls}" if llm.calls else "")
            + f"\nexit {1 if fail else 0} (fail_on={fail_on})"
        )
    for r in (
        missing
    ):  # a tool that did not run checked nothing: never let that pass quietly
        print(
            f"{c['y']}secagent: {r.tool}{' ' + r.image if r.image else ''} NOT RUN ({r.status}): "
            f"nothing it covers was checked{c['x']}",
            file=sys.stderr,
        )
    for p in problems:
        print(f"{c['y']}secagent: {p}{c['x']}", file=sys.stderr)
    if fail and quiet:  # e.g. the pre-commit hook: say what blocks the commit
        block = [r for r in open_rows if RK.SEV_RANK[r["sev"]] <= RK.SEV_RANK[fail_on]]
        for r in block[:12]:
            print(f"{r['prio']} {r['area']:8s} {r['where'][:50]:50s} {r['what'][:90]}")
        print(
            f"secagent: {len(block)} finding(s) at or above '{fail_on}'. Fix them, or accept one with a "
            f"'secagent: ignore' comment. Full report: {rel}/report.md"
        )
    return 1 if fail else 0


def run() -> None:
    """Console entry point."""
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
