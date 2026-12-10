"""Find: run the scanners that already do this well, each into its own SARIF or JSON file.

    semgrep      code, 30+ languages, plus secagent's own rules (secagent/rules/semgrep)
    bandit       risky Python (PyCQA)
    gitleaks     secrets
    trivy        misconfiguration in Dockerfiles, Kubernetes, Terraform
    osv-scanner  vulnerable dependencies, every lockfile          (JSON: Rank needs fixed versions)
    pip-audit    vulnerable Python requirements                   (JSON, same reason)

A tool that is missing, crashes, times out or writes something unreadable is reported as
not run, never as clean. Exit codes are ignored: most of these exit 1 when they find something,
so a run counts when its output file parses.

The gitleaks report holds secret values in clear: keep outdir private and short-lived.
secagent.sarif masks them as soon as they are read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, replace
from typing import Callable

from . import sarif
from .finding import Hit

_PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*(\[[^\]]*\])?\s*===?\s*[^\s;]+")
TOOLS = ("semgrep", "bandit", "gitleaks", "trivy", "osv-scanner", "pip-audit")
SARIF_TOOLS = ("semgrep", "bandit", "gitleaks", "trivy")
OUTPUT = {
    "semgrep": "semgrep.sarif",
    "bandit": "bandit.sarif",
    "gitleaks": "gitleaks.sarif",
    "trivy": "trivy.sarif",
    "osv-scanner": "osv.json",
    "pip-audit": "pip-audit.json",
}
NO_MANIFEST = "No package sources found"
RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "semgrep")
DEFAULT_EXCLUDES = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "site-packages",
    ".tox",
    "dist",
    "build",
    ".secagent",
    "tests",
    "test",
)


@dataclass(frozen=True)
class Options:
    """How to run the tools; every field has a value, nothing is guessed at run time."""

    semgrep_configs: tuple[str, ...] = ("p/default",)
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES
    timeout: int = 900
    images: tuple[str, ...] = ()  # container images trivy checks for known flaws


@dataclass(frozen=True)
class ToolRun:
    """One tool's run: where its output is, or why there is none."""

    tool: str
    status: str  # ok | not installed | skipped: … | failed: … | timed out after Ns
    output: str = ""
    seconds: float = 0.0
    image: str = ""  # trivy image runs: the image scanned

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def find_binary(name: str) -> str | None:
    """On PATH, or next to this Python (a venv used without activating it)."""
    return shutil.which(name) or shutil.which(
        name, path=os.path.dirname(sys.executable)
    )


def excluded(path: str, excludes) -> bool:
    """True when a path is under an excluded folder: "tests" matches any segment, "docs/" a prefix."""
    p = path.replace(os.sep, "/")
    while p.startswith("./"):
        p = p[2:]
    segments = p.split("/")[:-1]
    for e in excludes:
        if "/" in e.rstrip("/"):
            if p.startswith(e.rstrip("/") + "/"):
                return True
        elif e.endswith("/"):
            if p.startswith(e):
                return True
        elif e in segments:
            return True
    return False


def command(
    tool: str,
    binary: str,
    root: str,
    outdir: str,
    opts: Options,
    targets: tuple[str, ...] = (".",),
) -> tuple[list[str] | None, str | None]:
    """The argv for one tool, or None and the reason it does not apply to this repo.

    targets narrows semgrep and bandit to given files: the fixer re-runs them on the file it changed.
    """
    out = os.path.join(outdir, OUTPUT[tool])
    names = [e.rstrip("/") for e in opts.excludes]
    if tool == "semgrep":
        argv = [
            binary,
            "scan",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--sarif",
            "--output",
            out,
        ]
        for cfg in (*opts.semgrep_configs, RULES_DIR):
            argv += ["--config", cfg]
        for e in names:
            argv += ["--exclude", e]
        return argv + list(targets), None
    if tool == "bandit":
        argv = [binary, "-r", *targets, "-q", "-f", "sarif", "-o", out]
        return argv + (["-x", ",".join(f"./{e}" for e in names)] if names else []), None
    if tool == "gitleaks":
        cfg = _gitleaks_config(outdir, names)
        return [
            binary,
            "dir",
            ".",
            "--no-banner",
            "--config",
            cfg,
            "--report-format",
            "sarif",
            "--report-path",
            out,
        ], None
    if tool == "trivy":
        argv = [
            binary,
            "fs",
            "--quiet",
            "--scanners",
            "misconfig",
            "--format",
            "sarif",
            "--output",
            out,
        ]
        for e in names:
            argv += ["--skip-dirs", f"**/{e}"]
        return argv + ["."], None
    if tool == "osv-scanner":
        argv = [
            binary,
            "scan",
            "source",
            "-r",
            "--no-resolve",  # the versions pinned, not versions guessed through deps.dev
            "--format",
            "json",
            "--output-file",
            out,
        ]
        for e in names:
            argv += ["--x-exclude", e]
        return argv + ["."], None
    if tool == "pip-audit":
        reqs = sorted(
            f
            for f in os.listdir(root)
            if f.startswith("requirements") and f.endswith(".txt")
        )
        if not reqs:
            return None, "no requirements*.txt at the repo root"
        pinned = _pinned_requirements(root, reqs)
        if not pinned:
            return None, "no exact version (==) in requirements*.txt"
        # pip-audit --no-deps stops at the first unpinned line; those are reported separately
        listed = os.path.join(outdir, "pip-audit-requirements.txt")
        with open(listed, "w", encoding="utf-8") as fh:
            fh.write("\n".join(pinned) + "\n")
        argv = [binary, "-r", listed]
        return argv + [
            "--no-deps",
            "--disable-pip",
            "--progress-spinner",
            "off",
            "-f",
            "json",
            "-o",
            out,
        ], None
    raise ValueError(f"unknown tool: {tool}")


def run_tool(
    tool: str,
    root: str,
    outdir: str,
    opts: Options,
    which: Callable[[str], str | None] = find_binary,
    targets: tuple[str, ...] = (".",),
) -> ToolRun:
    """Run one tool on root (or on the given files under it); its output lands in outdir."""
    binary = which(tool)
    if not binary:
        return ToolRun(tool, "not installed")
    argv, skip = command(tool, binary, root, outdir, opts, targets)
    if argv is None:
        return ToolRun(tool, f"skipped: {skip}")
    run = _execute(tool, argv, root, os.path.join(outdir, OUTPUT[tool]), opts.timeout)
    if (
        tool == "osv-scanner" and NO_MANIFEST in run.status
    ):  # exit 128: nothing to check, not a failure
        return replace(run, status="skipped: no dependency manifest or lockfile found")
    return run


def run_images(
    images, outdir: str, opts: Options, which: Callable[[str], str | None] = find_binary
) -> list[ToolRun]:
    """Known flaws in the container images you deploy: one trivy run per image."""
    binary = which("trivy")
    runs = []
    for n, image in enumerate(images):
        if not binary:
            runs.append(ToolRun("trivy", "not installed", image=image))
            continue
        out = os.path.join(outdir, f"trivy-image-{n}.sarif")
        argv = [
            binary,
            "image",
            "--quiet",
            "--scanners",
            "vuln",
            "--format",
            "sarif",
            "--output",
            out,
            image,
        ]
        runs.append(
            replace(_execute("trivy", argv, outdir, out, opts.timeout), image=image)
        )
    return runs


def _execute(tool: str, argv: list[str], cwd: str, out: str, timeout: int) -> ToolRun:
    if os.path.exists(out):
        os.remove(out)  # never read a stale report as this run's
    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv, check=False, cwd=cwd, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return ToolRun(
            tool, f"timed out after {timeout}s", "", time.monotonic() - start
        )
    except OSError as exc:
        return ToolRun(tool, f"failed: {exc}", "", time.monotonic() - start)
    took = time.monotonic() - start
    if not _parses(out):
        lines = [
            ln
            for ln in (proc.stderr or proc.stdout or "").strip().splitlines()
            if ln.strip()
        ]
        reason = lines[-1][:160] if lines else f"no output (exit {proc.returncode})"
        return ToolRun(tool, f"failed: {reason}", "", took)
    return ToolRun(tool, "ok", out, took)


def run_tools(
    root: str,
    outdir: str,
    opts: Options,
    which: Callable[[str], str | None] = find_binary,
    only: tuple[str, ...] = TOOLS,
) -> list[ToolRun]:
    """Run every tool in turn (one heavy job at a time); a failure never stops the others."""
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    return [run_tool(t, root, outdir, opts, which) for t in only]


def collect(runs: list[ToolRun], root: str, excludes) -> tuple[list[Hit], list[str]]:
    """Every SARIF tool's hits, minus excluded paths; and the outputs that could not be read."""
    hits: list[Hit] = []
    problems: list[str] = []
    for run in runs:
        if not run.ok or run.tool not in SARIF_TOOLS:
            continue
        try:
            found = sarif.parse_file(run.output, run.tool, root)
        except sarif.SarifError as exc:
            problems.append(str(exc))
            continue
        if run.image:  # a flaw in an image is about the image, not a file of this repo
            hits.extend(
                replace(h, file=f"{run.image} · {h.file}", area="IMAGE") for h in found
            )
            continue
        hits.extend(h for h in found if not excluded(h.file, excludes))
    return hits, problems


def not_run(runs: list[ToolRun]) -> list[ToolRun]:
    """Tools that should have run and did not (skipped for a stated reason does not count)."""
    return [r for r in runs if not r.ok and not r.status.startswith("skipped")]


def summary(runs: list[ToolRun]) -> list[str]:
    """One line per tool, with NOT RUN where nothing was checked."""
    lines = []
    for r in runs:
        if r.ok:
            lines.append(f"{r.tool}: ok ({r.seconds:.1f}s)")
        elif r.status.startswith("skipped"):
            lines.append(f"{r.tool}: {r.status}")
        else:
            lines.append(f"{r.tool}: NOT RUN ({r.status})")
    return lines


def _pinned_requirements(root: str, files: list[str]) -> list[str]:
    """The requirement lines with an exact version, from the given files at the repo root."""
    out = []
    for name in files:
        with open(os.path.join(root, name), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                body = line.split("#", 1)[0].strip().rstrip("\\").strip()
                if _PINNED.match(body):
                    out.append(body)
    return list(dict.fromkeys(out))


def _parses(path: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            json.load(fh)
        return True
    except (OSError, ValueError):
        return False


def _gitleaks_config(outdir: str, names: list[str]) -> str:
    """The default gitleaks rules, plus an allowlist for the excluded folders (gitleaks has no --exclude)."""
    path = os.path.join(outdir, "gitleaks.toml")
    patterns = ", ".join(f"'''(^|/){_toml_regex(n)}/'''" for n in names)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(
            "[extend]\nuseDefault = true\n\n"
            "[[allowlists]]\n"
            'description = "secagent excludes"\n'
            f"paths = [{patterns}]\n"
        )
    return path


def _toml_regex(name: str) -> str:
    return "".join("\\" + c if c in ".^$*+?()[]{}|\\" else c for c in name)
