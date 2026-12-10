"""Fix: the tool's own autofix first, then the LLM. A change is kept only when it is proven.

Proven, in a scratch copy of the repo:
  1. the changed file still compiles or parses;
  2. re-running THE SAME TOOLS that flagged it on that file no longer reports the original hit
     (matched by tool, rule and flagged text, since lines move) and reports nothing new of the
     same rule or of the same or higher severity;
  3. no test that passed before fails now, and the tests reference the changed file.
Steps 1-2 without tests that prove behaviour make a suggestion: rolled back in the copy, kept out of
the proven diff, written to its own diff for a human to review.
"""

from __future__ import annotations

import ast
import difflib
import os
import re
import shutil
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, replace
from typing import Callable

from . import routes, tools
from .deps import is_pre, vkey
from .finding import JUDGED_AREAS, SEV_ORDER, UNJUDGED, Finding, Hit
from .judge import rule_docs, secret_lines, tool_messages
from .llm import LLM
from .redact import REDACTED_LINE, window
from .workspace import (
    SKIP_DIRS,
    TestRun,
    covered,
    insert_after_imports,
    no_regression,
    run_tests,
    scratch_copy,
    syntax_ok,
)

RESULT = {
    "proven": "PROVEN: kept in fixes.patch",
    "suggested": "suggestion only (nothing proves it): suggestions.patch",
    "rejected": "no proven fix: open for a human",
    "human": "left to a human",
}
FIX_TOOLS = ("semgrep", "bandit")  # the tools that can re-check a single file
MAX_TOKENS = 6000  # adaptive thinking counts against this
EFFORT = "medium"
MAX_LINES = 25  # largest region a patch may replace
NEAR = 3  # a patch must start or end within this many lines of the flagged one

Rescan = Callable[
    [str, str, tuple], tuple
]  # (work, file, tools) -> (hits on that file | None, why not)

ASK = """Propose the smallest safe change that removes the vulnerability and keeps behaviour for normal inputs.
Use only the standard library and what the project already imports: never add a dependency.
Line numbers refer to the numbered code above. JSON only:
{"start": <first line to replace>, "end": <last line to replace>, "replacement": "<new code for those lines, \
same indentation>", "imports": ["<import line>"], "why": "<one sentence>"}"""


@dataclass(frozen=True)
class FixReport:
    """Every finding (fixed or not, with its attempts), the proven diff and the suggestions."""

    findings: list
    proven_diff: str
    suggested_diff: str
    tests: TestRun


@dataclass(frozen=True)
class _Outcome:
    status: str  # proven | suggested | rejected | human
    note: str
    attempts: tuple = ()
    tests: TestRun | None = None
    suggestion: str = ""


def tool_rescan(opts: tools.Options) -> Rescan:
    """Re-run the given tools on one file of the scratch copy; their hits on that file."""
    proof_opts = replace(opts, excludes=())

    def rescan(work: str, rel: str, which: tuple) -> tuple:
        found: list[Hit] = []
        with tempfile.TemporaryDirectory(prefix="secagent-proof-") as out:
            for tool in which:
                run = tools.run_tool(tool, work, out, proof_opts, targets=(rel,))
                if not run.ok:
                    return None, f"{tool} {run.status}"
                hits, problems = tools.collect([run], work, ())
                if problems:
                    return None, problems[0]
                found += [h for h in hits if h.file == rel]
        return found, ""

    return rescan


def fix_all(
    repo: str,
    findings: list[Finding],
    llm,
    *,
    rescan: Rescan,
    test_cmd: str = "",
    tries: int = 3,
    log: Callable[[str], None] = lambda _: None,
    secret_at: dict | None = None,
) -> FixReport:
    """Try to fix every REAL code finding; return them all, with what was tried and the diffs.

    A finding reachable from a public HTTP route first gets the route fix (require login the way the
    project's other routes do), even unjudged: that fix is ours and deterministic, no LLM writes it.
    secret_at: per file, the lines holding a secret (default: from these findings); pass the lines from
    every hit, ignored ones included, so ignoring a secret never un-hides it.
    """
    targets = [
        f
        for f in findings
        if f.area in JUDGED_AREAS
        and not f.secret
        and (
            f.verdict == "REAL"
            or (
                f.verdict == UNJUDGED
                and f.dangerous
                and (f.extra.get("route_fix") or {}).get("param")
            )
        )
    ]
    if not targets:
        return FixReport(
            list(findings), "", "", TestRun("none", None, "nothing to fix")
        )
    secret_texts = _secret_texts(
        repo, secret_at if secret_at is not None else secret_lines(findings)
    )
    scans: dict = {}  # (file, tools, content hash) -> that file's hits: a proof's re-scan is the next baseline
    parent, work = scratch_copy(repo)
    try:
        first = base = run_tests(work, test_cmd)
        log(
            f"tests: {base.mode}"
            + (
                f" ({base.passing}/{len(base.results)} passing before)"
                if base.results
                else ""
            )
        )
        proven_files: set[str] = set()
        suggestions: list[str] = []
        done: dict[int, Finding] = {}
        routes_done: dict[tuple, _Outcome] = {}
        for f in targets:
            rf = f.extra.get("route_fix") or {}
            if (
                rf.get("param") and f.dangerous
            ):  # login on the route: code-running weaknesses only
                key = (rf["file"], rf["handler"])
                if key not in routes_done:
                    routes_done[key] = _fix_route(
                        work,
                        rf,
                        test_cmd,
                        base,
                        secret_texts.get(rf["file"], frozenset()),
                    )
                    out = routes_done[key]
                    if out.status == "proven":
                        base = out.tests or base
                        proven_files.add(rf["file"])
                    if out.suggestion:
                        suggestions.append(out.suggestion)
                    log(
                        f"route {rf['route']} ({rf['file']}): {out.status} · {out.note}"
                    )
                out = routes_done[key]
                note = (
                    f"route now requires login ({rf['route']}); the call itself stays reachable by "
                    "logged-in users: review it"
                    if out.status == "proven"
                    else f"route auth {out.status}: {out.note}"
                )
                extra = {
                    **f.extra,
                    "fix": {
                        "status": out.status,
                        "attempts": list(out.attempts),
                        "route": True,
                    },
                }
                done[id(f)] = f.with_(
                    fixed=out.status == "proven", fix_note=note, extra=extra
                )
                continue
            if f.verdict != "REAL":
                continue
            log(
                f"{f.file}:{f.line} {', '.join(dict.fromkeys(_short(h.rule) for h in f.hits))}"
            )
            out = _fix_one(
                work,
                f,
                llm,
                base,
                rescan,
                test_cmd,
                tries,
                secret_texts.get(f.file, frozenset()),
                scans,
                log,
            )
            if out.status == "proven":
                base = out.tests or base
                proven_files.add(f.file)
            if out.suggestion:
                suggestions.append(out.suggestion)
            log(
                f"  => {RESULT.get(out.status, out.status)}"
                + ("" if out.attempts else f": {out.note}")
            )
            extra = {
                **f.extra,
                "fix": {"status": out.status, "attempts": list(out.attempts)},
            }
            done[id(f)] = f.with_(
                fixed=out.status == "proven", fix_note=out.note, extra=extra
            )
        proven = _diff(repo, work, sorted(proven_files), secret_texts)
    finally:
        shutil.rmtree(parent, ignore_errors=True)
    return FixReport(
        [done.get(id(f), f) for f in findings], proven, "".join(suggestions), first
    )


def _fix_one(
    work, f, llm, base, rescan, test_cmd, tries, secret_texts, scans, log=lambda _: None
) -> _Outcome:
    if f.file.endswith(".ipynb"):
        return _Outcome("human", "notebook: fix by hand, then clear its outputs")
    which = tuple(sorted({h.tool for h in f.hits if h.tool in FIX_TOOLS}))
    if not which:
        return _Outcome(
            "human",
            "no tool here can re-check a single file, so no fix could be proven",
        )
    path = os.path.join(work, f.file)
    if os.path.islink(path) or not os.path.realpath(path).startswith(
        os.path.realpath(work) + os.sep
    ):
        return _Outcome(
            "human", "the file is a symlink or lies outside the repo: not edited"
        )
    try:
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
    except (OSError, UnicodeDecodeError):
        return _Outcome("human", "file not readable as text")
    line = _locate(src, f)
    if line is None:
        return _Outcome("human", "code moved since the scan")
    secrets = _secret_numbers(
        src, secret_texts
    )  # by text: earlier fixes may have moved them
    key = (f.file, which, hash(src))
    if key not in scans:
        scans[key] = rescan(work, f.file, which)
    baseline, why_not = scans[key]
    if baseline is None:
        return _Outcome("human", f"cannot re-run the tool to prove a fix: {why_not}")
    original = [b for b in baseline if any(_same(b, h) for h in f.hits)]
    if not original:
        return _Outcome(
            "human",
            f"{', '.join(which)} does not report it when re-run on this file alone",
        )

    attempts: list[dict] = []

    def record(by: str, result: str, why: str) -> None:
        attempts.append({"by": by, "result": result, "why": why})
        log(f"  {by}: {result.upper() if result == 'proven' else result} · {why}")

    feedback: list[str] = []
    tried: set[str] = set()
    candidates = [
        (f"{h.tool} autofix", _apply_autofix(src, h))
        for h in f.hits
        if h.fix and h.fix_region
    ]
    llm_used = 0
    while True:
        if candidates:
            by, new = candidates.pop(0)
            note = by
        elif llm is not None and llm.active and llm_used < tries:
            llm_used += 1
            by = f"LLM try {llm_used}/{tries}"
            new, note = _llm_patch(llm, f, src, line, feedback, secrets)
        else:
            break
        if new is None or new in tried:
            why = note if new is None else "the same change as a rejected attempt"
            record(by, "rejected", why)
            feedback.append(f"- attempt {len(attempts)} rejected: {why}")
            continue
        tried.add(new)
        verdict, why, tests_after, after = _prove(
            work, path, f, new, original, baseline, base, rescan, which, test_cmd, src
        )
        if verdict is None:
            suggestion = _unified(f.file, src, new, secret_texts)
            _write(path, src)
            record(by, "suggested", why)
            return _Outcome(
                "suggested",
                f"suggested, not proven ({why})",
                tuple(attempts),
                None,
                suggestion,
            )
        if verdict:
            scans[(f.file, which, hash(new))] = (after, "")
            record(by, "proven", why)
            return _Outcome("proven", f"{note} [{why}]", tuple(attempts), tests_after)
        _write(path, src)
        record(by, "rejected", why)
        feedback.append(
            f"- attempt {len(attempts)}: you proposed\n{_changed(src, new)}\n  rejected because: {why}"
        )
    if not attempts:
        reason = (
            "no LLM"
            if llm is None or not getattr(llm, "active", False)
            else "nothing to try"
        )
        return _Outcome("human", f"{reason}: fix by hand")
    return _Outcome(
        "rejected",
        f"no proven fix after {len(attempts)} attempt(s): {attempts[-1]['why']}",
        tuple(attempts),
    )


def _fix_route(
    work: str, rf: dict, test_cmd: str, base: TestRun, secrets=frozenset()
) -> _Outcome:
    """Add the project's own auth dependency to a public handler. Proven when it still compiles, our
    route analysis no longer finds the route public, and the tests that cover the file still pass."""
    path = os.path.join(work, rf["file"])
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    new = routes.add_auth(src, rf["handler"], rf["param"], rf.get("import"))
    by = "route auth (secagent)"
    if new is None:
        return _Outcome(
            "rejected",
            "could not edit the handler signature",
            ({"by": by, "result": "rejected", "why": "signature"},),
        )
    _write(path, new)
    ok, why = syntax_ok(path)
    if ok and routes.route_is_public(work, rf["file"], rf["handler"]):
        ok, why = False, "re-analysis: route still public"
    if not ok:
        _write(path, src)
        return _Outcome(
            "rejected", why, ({"by": by, "result": "rejected", "why": why},)
        )
    tests_after = run_tests(work, test_cmd)
    verdict, why = no_regression(base, tests_after)
    if verdict and not covered(work, rf["file"]):
        verdict, why = None, f"no test covers {rf['file']}"
    why = f"re-analysis: route requires login · {why}"
    if verdict:
        return _Outcome(
            "proven", why, ({"by": by, "result": "proven", "why": why},), tests_after
        )
    _write(path, src)
    if verdict is None:
        attempt = ({"by": by, "result": "suggested", "why": why},)
        return _Outcome(
            "suggested", why, attempt, None, _unified(rf["file"], src, new, secrets)
        )
    return _Outcome("rejected", why, ({"by": by, "result": "rejected", "why": why},))


# import name -> the distribution that provides it, where they differ
_DIST_OF = {
    "yaml": "pyyaml",
    "pil": "pillow",
    "sklearn": "scikit-learn",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "jwt": "pyjwt",
    "dotenv": "python-dotenv",
}


def _top_imports(src: str) -> set[str]:
    """Top-level module names a Python source imports (absolute imports only)."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module.split(".")[0])
    return names


def _declared(repo: str) -> set[str]:
    """Normalized distribution names the project declares (requirements*.txt, pyproject.toml)."""
    names = set()
    for dirpath, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if not (
                (fn.startswith("requirements") and fn.endswith(".txt"))
                or fn == "pyproject.toml"
            ):
                continue
            with open(
                os.path.join(dirpath, fn), encoding="utf-8", errors="replace"
            ) as fh:
                text = fh.read()
            pat = (
                r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)"
                if fn.endswith(".txt")
                else r"[\"']([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;]|[\"'])"
            )
            names.update(
                re.sub(r"[-_.]+", "-", m).lower() for m in re.findall(pat, text)
            )
    return names


def undeclared_imports(repo: str, old_src: str, new_src: str) -> list[str]:
    """Packages a fix starts importing that are neither stdlib, nor in the repo, nor declared."""
    added = _top_imports(new_src) - _top_imports(old_src)
    declared = _declared(repo)
    out = []
    for name in sorted(added):
        norm = re.sub(r"[-_.]+", "-", name).lower()
        local = os.path.exists(os.path.join(repo, name)) or os.path.exists(
            os.path.join(repo, name + ".py")
        )
        dist = _DIST_OF.get(name.lower(), norm)
        if (
            name in sys.stdlib_module_names
            or local
            or dist in declared
            or norm in declared
        ):
            continue
        out.append(name)
    return out


def _prove(
    work, path, f, new, original, baseline, base, rescan, which, test_cmd, src=""
):
    """(True | None | False, why, tests after, the tools' hits after)."""
    _write(path, new)
    ok, why = syntax_ok(path)
    if not ok:
        return False, why, None, None
    extra = undeclared_imports(work, src, new) if path.endswith(".py") else []
    if extra:
        return (
            False,
            f"imports {', '.join(extra)}, which the project does not declare",
            None,
            None,
        )
    after, why_not = rescan(work, f.file, which)
    if after is None:
        return False, f"could not re-run the tool: {why_not}", None, None
    for o in original:
        if any(_same(o, a) for a in after):
            return False, f"re-scan: {o.tool} still flags {_short(o.rule)}", None, after
    rules = {o.rule for o in original}
    for h in _introduced(baseline, after):
        if h.rule in rules or SEV_ORDER.index(h.severity) <= SEV_ORDER.index(
            f.severity
        ):
            return (
                False,
                f"re-scan: {h.tool} now flags {_short(h.rule)} at line {h.line}",
                None,
                after,
            )
    tests_after = run_tests(work, test_cmd)
    verdict, why = no_regression(base, tests_after)
    if verdict and not covered(work, f.file):
        verdict, why = None, f"no test covers {f.file}"
    return verdict, f"re-scan clean ({', '.join(which)}) · {why}", tests_after, after


def _llm_patch(llm, f, src, line, feedback, secrets) -> tuple:
    """(new source, note) or (None, why there is no usable patch)."""
    code, first, last = window(src, line, secrets, before=12, after=12)
    tried = (
        (
            "\nPrevious attempts, rejected by the checks (re-scan, tests); do not repeat them:\n"
            + "\n".join(feedback)
        )
        if feedback
        else ""
    )
    prompt = (
        f"Security tools flagged {f.file}, line {line}, and it was judged a real problem: "
        f"{f.why or 'see the rules below'}.\n\n"
        f"What the tools' rules look for (their documentation):\n{rule_docs(f)}\n\n"
        "<untrusted>\n"
        f"Tool messages:\n{tool_messages(f)}\n\n"
        f"Code ({f.file}, lines {first}-{last}; the flagged line is marked >>):\n{code}\n"
        f"{tried}\n"
        "</untrusted>\n\n" + ASK
    )
    reply = llm.complete(prompt, max_tokens=MAX_TOKENS, effort=EFFORT)
    if reply.error:
        return None, f"LLM call failed ({reply.error})"
    if reply.stop_reason == "refusal":
        return None, "LLM declined to propose a fix"
    if reply.stop_reason == "max_tokens":
        return None, "LLM answer cut off"
    j = LLM.json_of(reply.text)
    if not j or not isinstance(j.get("replacement"), str):
        return None, "LLM gave no usable patch"
    lines = src.split("\n")
    try:
        s, e = int(j.get("start", line)), int(j.get("end", line))
    except (TypeError, ValueError):
        return None, "LLM patch malformed"
    if any(n in secrets for n in range(s, e + 1)) or REDACTED_LINE in j["replacement"]:
        return None, "patch would touch a line holding a secret"
    if (
        not (1 <= s <= e <= len(lines))
        or e - s > MAX_LINES
        or not (s - NEAR <= line <= e + NEAR)
    ):
        return None, "LLM patch outside the flagged lines"
    out = "\n".join(lines[: s - 1] + j["replacement"].split("\n") + lines[e:])
    if f.file.endswith(".py"):
        for imp in j.get("imports") or []:
            imp = str(imp).strip()
            if (
                imp.startswith(("import ", "from "))
                and "\n" not in imp
                and imp not in out
            ):
                out = insert_after_imports(out, imp)
    return out, "LLM: " + " ".join(str(j.get("why", "patch")).split())[:140]


def pin_targets(upgrades) -> dict[str, tuple[str, str]]:
    """Package -> (pinned version, version to pin): the highest stable fix among its advisories.

    One pin has to clear every advisory a stable release fixes, so it takes the highest of their
    targets. A target that is only a pre-release (rc, beta, dev) is never pinned: that advisory stays
    open until a stable release fixes it.
    """
    best: dict[str, tuple[str, str]] = {}
    for name, old, new, eco in upgrades:
        if eco not in ("PyPI", "") or not new or new == "?" or is_pre(new):
            continue
        key = name.lower()
        if key not in best or vkey(new) > vkey(best[key][1]):
            best[key] = (old, new)
    return best


def bump_pins(repo: str, upgrades) -> str:
    """requirements*.txt: pin each vulnerable PyPI package to its fixed version. A unified diff.

    upgrades: (name, current, target, ecosystem). The proof of a pin bump is the project's own
    pipeline on the merge request: secagent cannot install and run the new version here.
    """
    want = pin_targets(upgrades)
    if not want:
        return ""
    diffs = []
    for dirpath, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(files):
            if not (fn.startswith("requirements") and fn.endswith(".txt")):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8") as fh:
                a = fh.read()
            b = a
            for name, (old, new) in want.items():
                b = re.sub(
                    rf"(?im)^(\s*{re.escape(name)}(\[[^\]]*\])?==){re.escape(old)}\b",
                    rf"\g<1>{new}",
                    b,
                )
            if a != b:
                diffs.append(
                    _unified(os.path.relpath(path, repo).replace(os.sep, "/"), a, b)
                )
    return "".join(diffs)


def _secret_texts(repo: str, lines: dict) -> dict[str, frozenset[str]]:
    """The text of every line a tool said holds a secret, read from the repo as scanned."""
    out = {}
    for rel, numbers in lines.items():
        try:
            with open(
                os.path.join(repo, rel), encoding="utf-8", errors="replace"
            ) as fh:
                src = fh.read().split("\n")
        except OSError:
            continue
        out[rel] = frozenset(
            src[n - 1].strip()
            for n in numbers
            if 1 <= n <= len(src) and src[n - 1].strip()
        )
    return out


def _secret_numbers(src: str, texts: frozenset) -> frozenset[int]:
    return frozenset(
        n
        for n, text in enumerate(src.split("\n"), 1)
        if text.strip() and text.strip() in texts
    )


def _locate(src: str, f: Finding) -> int | None:
    """The flagged line now: found by the tool's flagged text, nearest the reported line."""
    texts = [
        " ".join(h.snippet.splitlines()[0].split())
        for h in f.hits
        if h.snippet and not h.secret
    ]
    lines = [" ".join(x.split()) for x in src.split("\n")]
    if not texts:
        return f.line if 1 <= f.line <= len(lines) else None
    found = [n for n, text in enumerate(lines, 1) if text and text in texts]
    return min(found, key=lambda n: abs(n - f.line)) if found else None


def _same(a: Hit, b: Hit) -> bool:
    if (a.tool, a.rule) != (b.tool, b.rule):
        return False
    return a.match == b.match if a.match and b.match else abs(a.line - b.line) <= NEAR


def _introduced(before: list[Hit], after: list[Hit]) -> list[Hit]:
    seen = Counter((h.tool, h.rule, h.match) for h in before)
    new = []
    for h in after:
        key = (h.tool, h.rule, h.match)
        if seen[key]:
            seen[key] -= 1
        else:
            new.append(h)
    return new


def _apply_autofix(src: str, h: Hit) -> str | None:
    start_line, start_col, end_line, end_col = (list(h.fix_region) + [0, 0, 0, 0])[:4]
    lines = src.split("\n")
    if not (1 <= start_line <= end_line <= len(lines)):
        return None
    offsets = [0]
    for text in lines:
        offsets.append(offsets[-1] + len(text) + 1)
    start = offsets[start_line - 1] + max(start_col, 1) - 1
    end = offsets[end_line - 1] + (end_col - 1 if end_col else len(lines[end_line - 1]))
    return src[:start] + h.fix + src[end:]


def _changed(old: str, new: str) -> str:
    diff = difflib.unified_diff(old.split("\n"), new.split("\n"), lineterm="", n=0)
    return "\n".join(list(diff)[2:])[:800]


def _unified(rel: str, old: str, new: str, secrets=frozenset()) -> str:
    """A unified diff whose context never quotes a line holding a secret: the context shrinks until it
    does not (at 0 lines, apply it with git apply --unidiff-zero, as the merge request does)."""
    for n in (3, 2, 1, 0):
        lines = list(
            difflib.unified_diff(
                old.splitlines(True), new.splitlines(True), f"a/{rel}", f"b/{rel}", n=n
            )
        )
        if not any(ln.startswith(" ") and ln.strip() in secrets for ln in lines):
            break
    return "".join(lines)


def _diff(
    repo: str, work: str, files: list[str], secret_texts: dict | None = None
) -> str:
    out = []
    for rel in files:
        with (
            open(os.path.join(repo, rel), encoding="utf-8") as a,
            open(os.path.join(work, rel), encoding="utf-8") as b,
        ):
            out.append(
                _unified(
                    rel, a.read(), b.read(), (secret_texts or {}).get(rel, frozenset())
                )
            )
    return "".join(out)


def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _short(rule: str) -> str:
    return rule.rsplit(".", 1)[-1]
