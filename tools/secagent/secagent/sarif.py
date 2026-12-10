"""Read the SARIF every Find tool writes and merge it into one Finding per place.

Severity: Bandit's issue_severity, Trivy's "Severity:" line, else the SARIF level
(result, then the rule's default): error -> high, warning -> medium, note -> low.
Gitleaks results are secrets: critical, and the value is masked before it is kept anywhere.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace

from .finding import AREAS, SEV_ORDER, Finding, Hit, fingerprint, mask
from .redact import scrub, scrub_literals

LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
SECRET_TOOLS = {"gitleaks"}
# Rules whose flagged text is a secret value, so masking holds even when gitleaks did not run.
SECRET_RULES = {
    ("bandit", "B105"),
    ("bandit", "B106"),
    ("bandit", "B107"),
    ("semgrep", "secagent.agents.mcp-secret-in-env"),
}
MAX_SPAN = 3  # a region up to this many lines long folds the hits inside it into one Finding
CONFIG_TOOLS = {"trivy"}

_CWE = re.compile(r"cwe[-/](\d+)", re.IGNORECASE)
_TRIVY_SEV = re.compile(r"^Severity:\s*(\w+)", re.MULTILINE)
# Semgrep prefixes a local rule's id with its config path; ours always read secagent.<area>.<name>.
_OWN = re.compile(r"(?:^|\.)(secagent\.(?:secrets|exposure|agents|code|config|image)\.[\w.-]+)$")
_OWN_SEV = "secagent-severity-"


class SarifError(Exception):
    """The file is missing or is not SARIF this module understands."""


def parse_file(path: str, tool: str, root: str | None = None) -> list[Hit]:
    """Every result in a SARIF file as Hits, paths relative to the scanned root."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SarifError(f"{tool}: cannot read {path}: {exc}") from exc
    return parse(doc, tool, root)


def parse(doc: dict, tool: str, root: str | None = None) -> list[Hit]:
    """Every result in a parsed SARIF document as Hits."""
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise SarifError(f"{tool}: not a SARIF document (no runs)")
    hits: list[Hit] = []
    for run in doc["runs"]:
        rules = (run.get("tool", {}).get("driver", {}) or {}).get("rules") or []
        by_id = {r.get("id"): r for r in rules}
        for res in run.get("results") or []:
            hit = _hit(tool, res, _rule_for(res, rules, by_id), root)
            if hit:
                hits.append(hit)
    return hits


def merge(hits: list[Hit]) -> list[Finding]:
    """One Finding per place, every tool's hits on it, worst first.

    Hits on the same line share a place; so do hits inside a short region another tool flagged
    (Semgrep's `with tarfile.open(...)` block at 42-43 and Bandit's extractall at 43). A secret
    seen by one tool masks the same line in every other tool's hit.
    """
    by_file: dict[str, list[Hit]] = {}
    for h in hits:
        by_file.setdefault(h.file, []).append(h)
    found = []
    for file, hs in by_file.items():
        for start, group in _clusters(sorted(hs, key=lambda h: (h.line, h.end_line))):
            found.append(Finding(file=file, line=start, hits=_mask_together(group)))
    return sorted(found, key=lambda x: (SEV_ORDER.index(x.severity), AREAS.index(x.area), x.file, x.line))


def _clusters(hits: list[Hit]):
    clusters: list[list] = []  # [start, end, hits]
    for h in hits:
        end = h.end_line if 0 <= h.end_line - h.line <= MAX_SPAN else h.line
        if clusters and h.line <= clusters[-1][1]:
            clusters[-1][1] = max(clusters[-1][1], end)
            clusters[-1][2].append(h)
        else:
            clusters.append([h.line, end, [h]])
    return [(c[0], c[2]) for c in clusters]


def _mask_together(hits: list[Hit]) -> tuple[Hit, ...]:
    if not any(h.secret for h in hits):
        return tuple(hits)
    return tuple(
        h
        if h.secret
        else replace(
            h,
            snippet=scrub_literals(h.snippet),
            message=scrub_literals(h.message),
            match=fingerprint(h.match),
            secret=True,
        )
        for h in hits
    )


def _rule_for(res: dict, rules: list, by_id: dict) -> dict:
    idx = res.get("ruleIndex")
    if isinstance(idx, int) and 0 <= idx < len(rules):
        return rules[idx]
    return by_id.get(res.get("ruleId"), {})


def _hit(tool: str, res: dict, rule: dict, root: str | None) -> Hit | None:
    locs = res.get("locations") or []
    if not locs:
        return None
    phys = locs[0].get("physicalLocation", {})
    file = _relpath(phys.get("artifactLocation", {}).get("uri", ""), root)
    region = phys.get("region", {})
    if not file:
        return None
    rule_id = _own_id(res.get("ruleId") or rule.get("id", ""))
    message = (res.get("message") or {}).get("text", "").strip()
    raw = (region.get("snippet") or {}).get("text", "").strip()
    line = int(region.get("startLine") or 1)
    fix_text, fix_region = _autofix(res)
    secret = (
        tool in SECRET_TOOLS
        or (tool, rule_id) in SECRET_RULES
        or (tool == "semgrep" and ".secrets." in rule_id)
    )
    if tool in SECRET_TOOLS:  # the snippet IS the secret
        snippet, message = mask(raw), message.replace(raw, mask(raw)) if raw else message
    elif secret:  # the snippet is a line that holds one
        snippet, message = scrub_literals(raw), scrub_literals(message)
    else:
        snippet, message = scrub(raw), scrub(message)
    return Hit(
        tool=tool,
        rule=rule_id,
        file=file,
        line=line,
        message=message,
        severity="critical" if tool in SECRET_TOOLS else _severity(res, rule, message),
        area=_area(tool, rule_id),
        help=_help(rule),
        help_uri=rule.get("helpUri", ""),
        cwe=_cwe(rule, res),
        confidence=_confidence(rule, res),
        snippet=snippet,
        match=fingerprint(raw) if secret else " ".join(snippet.split()),
        fix=fix_text,
        fix_region=fix_region,
        end_line=int(region.get("endLine") or line),
        secret=secret,
    )


def _severity(res: dict, rule: dict, message: str) -> str:
    for tag in (rule.get("properties") or {}).get("tags") or []:
        if str(tag).startswith(_OWN_SEV) and str(tag)[len(_OWN_SEV) :] in SEV_ORDER:
            return str(tag)[len(_OWN_SEV) :]
    props = res.get("properties") or {}
    named = str(props.get("issue_severity", "")).lower()
    if named in SEV_ORDER:
        return named
    m = _TRIVY_SEV.search(message)
    if m and m.group(1).lower() in SEV_ORDER:
        return m.group(1).lower()
    level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return LEVELS.get(level, "medium")


def _area(tool: str, rule_id: str) -> str:
    if tool in SECRET_TOOLS:
        return "SECRETS"
    if _OWN.fullmatch(rule_id):  # our own Semgrep rules: secagent.<area>.<name>
        return rule_id.split(".")[1].upper()
    if tool in CONFIG_TOOLS:
        return "IMAGE" if rule_id.upper().startswith(("CVE-", "GHSA-")) else "CONFIG"
    return "CODE"


def _own_id(rule_id: str) -> str:
    m = _OWN.search(rule_id)
    return m.group(1) if m else rule_id


def _help(rule: dict) -> str:
    for key in ("fullDescription", "help", "shortDescription"):
        text = (rule.get(key) or {}).get("text", "").strip()
        if text:
            return text
    return ""


def _cwe(rule: dict, res: dict) -> tuple[str, ...]:
    tags = list((rule.get("properties") or {}).get("tags") or []) + list(
        (res.get("properties") or {}).get("tags") or []
    )
    seen: list[str] = []
    for t in tags:
        for n in _CWE.findall(str(t)):
            c = f"CWE-{n}"
            if c not in seen:
                seen.append(c)
    return tuple(seen)


def _confidence(rule: dict, res: dict) -> str:
    named = str((res.get("properties") or {}).get("issue_confidence", "")).lower()
    if named:
        return named
    for t in (rule.get("properties") or {}).get("tags") or []:
        m = re.match(r"(LOW|MEDIUM|HIGH) CONFIDENCE$", str(t))
        if m:
            return m.group(1).lower()
    return ""


def _autofix(res: dict) -> tuple[str, tuple[int, int, int, int]]:
    """The tool's own replacement text and the region it replaces (start line/col, end line/col; 1-based)."""
    for fx in res.get("fixes") or []:
        for change in fx.get("artifactChanges") or []:
            for rep in change.get("replacements") or []:
                text = (rep.get("insertedContent") or {}).get("text")
                region = rep.get("deletedRegion") or {}
                if text is None or not region.get("startLine"):
                    continue
                start = int(region["startLine"])
                return text, (
                    start,
                    int(region.get("startColumn") or 1),
                    int(region.get("endLine") or start),
                    int(region.get("endColumn") or 0),
                )
    return "", ()


def _relpath(uri: str, root: str | None) -> str:
    p = uri.removeprefix("file://")
    if root:
        base = root.rstrip("/") + "/"
        p = p.removeprefix(base)
    while p.startswith("./"):
        p = p[2:]
    return p
