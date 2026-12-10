"""Where fixes are tried, and the project's own tests that judge them.

Fixes are applied to a scratch copy, never to the repo. The copy keeps symlinks as links, so a
link inside the repo cannot pull files from outside it into the copy or the diff.
The test command is split like a shell would, but no shell runs it.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

CHECKERS = {
    ".py": [sys.executable, "-m", "py_compile"],
    ".js": ["node", "--check"],
    ".mjs": ["node", "--check"],
    ".cjs": ["node", "--check"],
    ".php": ["php", "-l"],
    ".rb": ["ruby", "-c"],
    ".go": ["gofmt", "-e"],
}
SKIP_DIRS = (".git", ".venv", "venv", "node_modules", ".secagent", "__pycache__")
TEST_TIMEOUT = 1800

_RUNNER = """import json, sys, unittest
suite = unittest.defaultTestLoader.discover("tests", top_level_dir=".")
out = {}
def walk(s):
    for t in s:
        if isinstance(t, unittest.TestSuite):
            walk(t)
        else:
            r = unittest.TestResult()
            t.run(r)
            out[t.id()] = r.wasSuccessful()
walk(suite)
sys.stdout.write("@@RESULT@@" + json.dumps(out))
"""


@dataclass(frozen=True)
class TestRun:
    """One run of the project's tests. results: test id -> passed; None when they could not run."""

    mode: str  # command | unittest | none
    results: dict | None = None
    note: str = ""

    @property
    def passing(self) -> int:
        return sum(bool(v) for v in (self.results or {}).values())


def scratch_copy(repo: str) -> tuple[str, str]:
    """A private copy of the repo: (folder to delete afterwards, the copy)."""
    parent = tempfile.mkdtemp(prefix="secagent-fix-")
    work = os.path.join(parent, os.path.basename(os.path.abspath(repo).rstrip(os.sep)) or "repo")
    shutil.copytree(repo, work, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", ".secagent"))
    return parent, work


def syntax_ok(path: str) -> tuple[bool, str]:
    """The file still compiles or parses, where a checker for its language is installed."""
    cmd = CHECKERS.get(os.path.splitext(path)[1])
    if not cmd or not shutil.which(cmd[0]):
        return True, "no syntax checker for this language"
    r = subprocess.run([*cmd, path], capture_output=True, text=True, check=False)
    return r.returncode == 0, "" if r.returncode == 0 else "does not compile / parse"


def run_tests(work: str, test_cmd: str = "", timeout: int = TEST_TIMEOUT) -> TestRun:
    """The project's tests: its own command if configured, else a unittest suite under tests/."""
    if test_cmd:
        try:
            r = subprocess.run(
                shlex.split(test_cmd), cwd=work, capture_output=True, text=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired:
            return TestRun("command", {"__exit__": False}, f"timed out after {timeout}s")
        except OSError as exc:
            return TestRun("command", None, f"could not start: {exc}")
        return TestRun("command", {"__exit__": r.returncode == 0})
    tests = os.path.join(work, "tests")
    if not (os.path.isdir(tests) and any(f.endswith(".py") for f in os.listdir(tests))):
        return TestRun("none", None, "no tests")
    try:
        r = subprocess.run(
            [sys.executable, "-c", _RUNNER],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return TestRun("unittest", None, f"timed out after {timeout}s")
    if "@@RESULT@@" not in r.stdout:
        tail = (r.stderr.strip().splitlines() or ["no output"])[-1]
        return TestRun("unittest", None, f"test run failed: {tail[:160]}")
    return TestRun("unittest", json.loads(r.stdout.split("@@RESULT@@")[-1]))


def no_regression(before: TestRun, after: TestRun) -> tuple[bool | None, str]:
    """True: nothing that passed now fails. None: nothing to prove it with. False: something broke."""
    if before.results is None:
        return None, f"no tests to prove it ({before.note or 'none'})"
    if after.results is None:
        return False, f"tests did not finish ({after.note})"
    if "__exit__" in before.results:
        if not before.results["__exit__"]:
            return None, "test command already failing before the fix"
        ok = bool(after.results.get("__exit__"))
        return ok, "tests pass" if ok else f"tests now FAIL{' (' + after.note + ')' if after.note else ''}"
    broke = [t for t, ok in before.results.items() if ok and not after.results.get(t, False)]
    if broke:
        return False, f"broke {len(broke)} test(s): {', '.join(t.rsplit('.', 1)[-1] for t in broke[:2])}"
    newly = [t for t, ok in after.results.items() if ok and not before.results.get(t, False)]
    return True, "no test broken" + (
        f", now passing: {', '.join(t.rsplit('.', 1)[-1] for t in newly[:2])}" if newly else ""
    )


def covered(work: str, rel: str) -> bool:
    """Do the tests reference this file at all? 'No test broken' proves nothing about code no test imports."""
    rel = rel.replace("\\", "/")
    stem = os.path.splitext(os.path.basename(rel))[0]
    if rel.endswith(".py"):
        mod = rel[:-3].replace("/", ".")
        pat = re.compile(
            rf"(\b{re.escape(mod)}\b|\bimport {re.escape(stem)}\b|from \S*\b{re.escape(stem)} import|"
            rf"from \S+ import [^\n]*\b{re.escape(stem)}\b)"
        )
    else:  # JS/TS/Go/PHP...: the test names the module somewhere (require/import/include)
        pat = re.compile(rf"[\"'/.]{re.escape(stem)}(\.\w+)?[\"']")
    for dirpath, dirs, files in os.walk(work):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        in_tests = re.search(
            r"(^|/)(tests?|__tests__)(/|$)", os.path.relpath(dirpath, work).replace("\\", "/")
        )
        for fn in files:
            low = fn.lower()
            if not (
                in_tests or low.startswith("test") or any(k in low for k in (".test.", ".spec.", "_test."))
            ):
                continue
            try:
                with open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace") as fh:
                    if pat.search(fh.read()):
                        return True
            except OSError:
                continue
    return False


def walk(root: str):
    """Every file under root, skipping VCS, virtualenv, dependency and build folders."""
    skip = set(SKIP_DIRS) | {"site-packages", ".tox", "dist", "build", "target", "vendor"}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for fn in sorted(files):
            yield os.path.join(dirpath, fn)


def insert_after_imports(src: str, block: str) -> str:
    """Put a line (an import, a helper) after the module's last top-level import."""
    lines = src.split("\n")
    last = 0
    for i, line in enumerate(lines):
        if re.match(r"(def |class |@)", line):
            break
        if re.match(r"(import |from \S+ import )", line):
            last = i
    lines.insert(last + 1, block.rstrip("\n"))
    return "\n".join(lines)
