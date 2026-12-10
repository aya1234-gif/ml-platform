"""Rank: findings and advisories become report rows, worst first, with the reason for each priority.

Code findings keep the tool's severity unless something we know changes it: a public HTTP route
reaching the code makes it critical; code no route reaches, or only behind login, is not critical.
The LLM's verdict decides whether a code finding is shown (FALSE_ALARM is kept in the JSON only).
"""

from __future__ import annotations

from .finding import FACT, UNJUDGED, Finding, Hit

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIO_OF_SEV = {
    "critical": "P0",
    "high": "P1",
    "medium": "P2",
    "low": "P3",
    "info": "P3",
}
ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
HIDDEN = ("ignored", "false alarm")
JUPYTER = ("jupyter", "notebook", "jupyterlab", "jupyter-server")
# our exposure rules -> the packages whose advisories become internet-exposed when the repo starts them so
EXPOSES = {
    "ray-dashboard-all-interfaces": ("ray",),
    "mlflow-all-interfaces": ("mlflow",),
    "langflow-all-interfaces": ("langflow",),
    "jupyter-all-interfaces": JUPYTER,
    "jupyter-empty-token": JUPYTER,
}


def finding_row(f: Finding) -> dict:
    """One report row for one place in the code."""
    sev = "low" if f.severity == "info" else f.severity
    head = f.hits[0]
    what = "; ".join(
        dict.fromkeys(
            f"{_short(h.rule)}: {' '.join(h.message.split())[:160]}" for h in f.hits
        )
    )
    if f.verdict == "REAL":
        what += f" · {f.why}"
    elif f.verdict == UNJUDGED:
        what += f" · UNJUDGED ({f.why})"
    elif f.verdict != FACT:
        what += f" · {f.why}"
    fix = _advice(f)
    reach = f.extra.get("reach")
    public = reach == "public" and f.verdict != "FALSE_ALARM"
    if public and f.dangerous and SEV_RANK[sev] <= SEV_RANK["medium"]:
        sev = "critical"  # outside input, no login, and a weakness that runs code or reaches files
        rf = f.extra["route_fix"]
        what = f"{f.extra['reach_why']}. {what}"
        fix = (
            f"Require authentication on {rf['route']} ({rf['file']}:{rf['line']})"
            + (
                f": add `{rf['param']}` like the project's other routes"
                if rf.get("param")
                else ""
            )
            + f". Then: {fix}"
        )
    elif public:  # reachable without login, but not a code-running weakness: one step up if confirmed
        what = f"{f.extra['reach_why']}. {what}"
        if f.verdict == "REAL" and SEV_RANK[sev] > SEV_RANK["high"]:
            sev = {"medium": "high", "low": "medium"}.get(sev, sev)
    elif reach in ("authenticated", "none"):
        what = f"{f.extra['reach_why']}. {what}"
        if sev == "critical":
            sev = "high"
    row = {
        "prio": PRIO_OF_SEV[sev],
        "sev": sev,
        "area": f.area,
        "where": f"{f.file}:{f.line}",
        "file": f.file,
        "line": f.line,
        "rule": head.rule,
        "what": what,
        "fix": fix,
        "clock": "",
        "engine": ", ".join(f.tools),
        "verdict": f.verdict,
    }
    attempts = (f.extra.get("fix") or {}).get("attempts")
    if attempts:  # what was tried and why each was kept or rejected: the JSON report shows the proof
        row["fix_attempts"] = list(attempts)
    status = _status(f)
    return {**row, "status": status} if status else row


def ignored_row(h: Hit, why: str) -> dict:
    sev = "low" if h.severity == "info" else h.severity
    return {
        "prio": PRIO_OF_SEV[sev],
        "sev": sev,
        "area": h.area,
        "where": f"{h.file}:{h.line}",
        "file": h.file,
        "line": h.line,
        "rule": h.rule,
        "what": f"{_short(h.rule)}: {' '.join(h.message.split())[:160]}",
        "fix": "",
        "clock": "",
        "engine": h.tool,
        "status": "ignored",
        "ignored_because": why,
    }


def exposure(findings: list[Finding], configured: dict) -> dict:
    """The configured exposure, plus every server the repo itself starts on all interfaces."""
    out = dict(configured)
    for f in findings:
        for h in f.hits:
            for pkg in EXPOSES.get(h.rule.rsplit(".", 1)[-1], ()):
                out.setdefault(
                    pkg, {"exposure": "internet", "seen": f"{f.file}:{f.line}"}
                )
    return out


def sort_rows(rows: list[dict]) -> list[dict]:
    return sorted(
        rows,
        key=lambda r: (
            r.get("status") in HIDDEN,
            ORDER[r["prio"]],
            SEV_RANK[r["sev"]],
            r["area"],
            r["where"],
        ),
    )


def visible(rows: list[dict]) -> list[dict]:
    """What the human report, SARIF and the GitLab report show."""
    return [r for r in rows if r.get("status") not in HIDDEN]


def is_open(row: dict) -> bool:
    status = row.get("status", "")
    return status not in HIDDEN and not status.startswith("fixed")


def _status(f: Finding) -> str:
    if f.verdict == "FALSE_ALARM":
        return "false alarm"
    fix = f.extra.get("fix") or {}
    if f.fixed and fix.get(
        "route"
    ):  # login now guards the route; the dangerous call is still there
        return "open: route now requires login (proven patch); review the call itself"
    if f.fixed:
        return "fixed (proven patch)"
    if fix.get("status") == "suggested":
        return "suggestion (not proven)"
    if fix:
        return f"open: {f.fix_note}"
    return ""


def _advice(f: Finding) -> str:
    own = [h for h in f.hits if h.rule.startswith("secagent.")]
    if own:
        return " ".join(own[0].message.split())
    if f.area == "SECRETS":
        return "Revoke and rotate it now, then remove it from the code and the git history."
    uris = list(dict.fromkeys(h.help_uri for h in f.hits if h.help_uri))
    return ("see " + " · ".join(uris)) if uris else "see the tool's rule documentation"


def _short(rule: str) -> str:
    return rule.rsplit(".", 1)[-1] if rule.count(".") > 2 else rule
