"""Rank's inputs for dependencies: what osv-scanner and pip-audit found, one advisory per flaw per package.

The same flaw arrives under several ids (CVE, GHSA, PYSEC) and from several tools. Advisories for the
same installed package whose id sets overlap are merged: their fixed versions add up, the highest
severity wins, and the primary id is the CVE when there is one (KEV and EPSS are keyed by CVE).
"""

from __future__ import annotations

import os
import re

from . import deps
from .deps import _malicious, vkey

LABEL_CVSS = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
ID_ORDER = ("CVE-", "GHSA-", "PYSEC-", "MAL-")
VERSION_RANGES = ("ECOSYSTEM", "SEMVER")
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)(\[[^\]]*\])?\s*(.*)$")


def from_osv_scanner(doc: dict, root: str | None = None) -> list[dict]:
    """Advisories from `osv-scanner scan source --format json`."""
    out = []
    for res in doc.get("results") or []:
        src = _rel((res.get("source") or {}).get("path", ""), root)
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            group_cvss = {}
            for g in pkg.get("groups") or []:
                score = _float(g.get("max_severity"))
                for i in g.get("ids") or []:
                    group_cvss[i] = score
            for v in pkg.get("vulnerabilities") or []:
                ids = [v["id"], *(v.get("aliases") or [])]
                fixed = sorted(
                    {
                        e["fixed"]
                        for a in v.get("affected") or []
                        for r in a.get("ranges") or []
                        if r.get("type") in VERSION_RANGES  # GIT ranges name commits, not releases
                        for e in r.get("events") or []
                        if "fixed" in e
                    },
                    key=vkey,
                )
                label = str((v.get("database_specific") or {}).get("severity", "")).upper()
                text = f"{v.get('summary') or ''} {v.get('details') or ''}"
                out.append(
                    _adv(
                        ids,
                        p.get("ecosystem", ""),
                        p.get("name", "?"),
                        p.get("version", "?"),
                        fixed,
                        group_cvss.get(v["id"]) or LABEL_CVSS.get(label, 5.0),
                        v.get("published", ""),
                        v.get("summary") or v.get("details") or "",
                        _malicious(v["id"], text),
                        src,
                        "osv-scanner",
                    )
                )
    return out


def from_pip_audit(doc: dict, file: str) -> list[dict]:
    """Advisories from `pip-audit -f json` (no severity in its output: Rank uses KEV/EPSS and the others)."""
    out = []
    for dep in doc.get("dependencies") or []:
        for v in dep.get("vulns") or []:
            desc = v.get("description") or ""
            out.append(
                _adv(
                    [v["id"], *(v.get("aliases") or [])],
                    "PyPI",
                    dep["name"],
                    dep.get("version", "?"),
                    sorted(set(v.get("fix_versions") or []), key=vkey),
                    5.0,
                    "",
                    desc,
                    _malicious(v["id"], desc),
                    file,
                    "pip-audit",
                )
            )
    return out


def pip_audit_skipped(doc: dict) -> list[tuple[str, str, str]]:
    """Packages pip-audit could not check (not on PyPI, unpinned): (name, version, reason)."""
    return [
        (d["name"], d.get("version", "?"), d["skip_reason"])
        for d in doc.get("dependencies") or []
        if d.get("skip_reason")
    ]


def merge(advs: list[dict]) -> list[dict]:
    """One advisory per flaw per installed package: overlapping id sets on the same package merge."""
    parent = list(range(len(advs)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[tuple, int] = {}
    for i, a in enumerate(advs):
        pkg = (a["ecosystem"].lower(), a["package"].lower(), a["version"])
        for alias in a["aliases"]:
            j = owner.setdefault((*pkg, alias), i)
            if j != i:
                parent[find(i)] = find(j)
    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(advs):
        groups.setdefault(find(i), []).append(a)
    return [_combine(g) for _, g in sorted(groups.items())]


def unpinned(
    root: str, skip=(".git", ".venv", "venv", "node_modules", ".secagent", "tests")
) -> list[tuple[str, int, str]]:
    """requirements*.txt entries without an exact version: no tool can say which release is installed."""
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for fn in sorted(files):
            if not (fn.startswith("requirements") and fn.endswith(".txt")):
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    body = line.split("#", 1)[0].strip()
                    if not body or body.startswith(("-", "git+", "http:", "https:", "file:")):
                        continue
                    m = _REQ.match(body)
                    if m and "==" not in m.group(3) and "@" not in m.group(3):
                        out.append((rel, n, m.group(1).lower()))
    return out


def primary(ids) -> str:
    """The id Rank and the report use: CVE first (KEV and EPSS know CVEs), then GHSA, PYSEC, MAL."""
    for prefix in ID_ORDER:
        hits = sorted(i for i in ids if i.startswith(prefix))
        if hits:
            return hits[0]
    return min(ids)


def _adv(ids, eco, name, version, fixed, cvss, published, summary, malicious, file, source) -> dict:
    eco = "PyPI" if eco.lower() == "pypi" else eco
    return {
        "id": primary(ids),
        "aliases": sorted(set(ids)),
        "package": name.lower() if eco == "PyPI" else name,
        "ecosystem": eco,
        "version": version,
        "fixed": fixed or ["?"],
        "cvss": cvss,
        "epss": 0.0,
        "kev": False,
        "published": published,
        "summary": " ".join(summary.split())[:110],
        "function": None,
        "malicious": malicious,
        "file": file,
        "sources": [source],
    }


def _combine(group: list[dict]) -> dict:
    first = group[0]
    ids = sorted({i for a in group for i in a["aliases"]})
    fixed = sorted({f for a in group for f in a["fixed"] if f != "?"}, key=vkey) or ["?"]
    published = sorted(a["published"] for a in group if a["published"])
    return {
        **first,
        "id": primary(ids),
        "aliases": ids,
        "fixed": fixed,
        "cvss": max(a["cvss"] for a in group),
        "published": published[0] if published else "",
        "summary": next((a["summary"] for a in group if a["summary"]), ""),
        "malicious": any(a["malicious"] for a in group),
        "sources": sorted({s for a in group for s in a["sources"]}),
    }


def _rel(path: str, root: str | None) -> str:
    if root and path.startswith(root.rstrip("/") + "/"):
        return path[len(root.rstrip("/")) + 1 :]
    return os.path.basename(path) if os.path.isabs(path) else path


def _float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def gather(root: str, cfg: dict, docs: dict, pins: list, online: bool) -> tuple[list[dict], str, list[str]]:
    """Every dependency advisory for this repo, where they came from, and what could not be checked.

    docs: the parsed osv-scanner / pip-audit outputs (None for a tool that did not run).
    Sources, first that applies: the configured advisories file; the tools' outputs; with --online
    and no tool output, OSV.dev directly. --online adds KEV, EPSS and the fix release dates;
    without it the clock runs from the advisory's publication date.
    """
    notes: list[str] = []
    path = cfg.get("advisories_file") or ""
    if path and os.path.exists(path):
        advs, label = deps.from_file(path, pins), f"advisory file {os.path.basename(path)}"
    else:
        advs, used = [], []
        if docs.get("osv-scanner") is not None:
            advs += from_osv_scanner(docs["osv-scanner"], root)
            used.append("osv-scanner")
        if docs.get("pip-audit") is not None:
            reqs = sorted(f for f in os.listdir(root) if f.startswith("requirements") and f.endswith(".txt"))
            advs += from_pip_audit(docs["pip-audit"], ", ".join(reqs))
            used.append("pip-audit")
            skipped = pip_audit_skipped(docs["pip-audit"])
            if skipped:
                notes.append(
                    f"pip-audit could not check {len(skipped)} package(s): "
                    + ", ".join(f"{n} {v}" for n, v, _ in skipped[:5])
                )
        if not used and online and pins:
            try:
                advs, label = deps.online(pins)
                return advs, label + " + CISA KEV + FIRST EPSS", notes + _unpinned_note(root)
            except Exception as exc:  # noqa: BLE001 closed network: say so, never guess
                return [], f"online sources unreachable ({type(exc).__name__})", notes + _unpinned_note(root)
        advs = merge(advs)
        label = " + ".join(used) or "not checked (no dependency tool ran; set advisories_file or use --online)"
    if online:
        try:
            deps.enrich(advs, pins)
            label += " + CISA KEV + FIRST EPSS" + (f" ({', '.join(deps.enrich.notes)})" if deps.enrich.notes else "")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"KEV/EPSS unreachable ({type(exc).__name__})")
            deps.date_clock(advs)
    else:
        deps.date_clock(advs)
    return advs, label, notes + _unpinned_note(root)


def _unpinned_note(root: str) -> list[str]:
    loose = unpinned(root)
    if not loose:
        return []
    names = ", ".join(f"{name} ({rel}:{n})" for rel, n, name in loose[:5])
    return [f"{len(loose)} requirement(s) without an exact version, so no tool can say which release runs: {names}"]
