"""Reports: Markdown (humans), JSON (scripts), SARIF 2.1.0 (IDEs, GitHub), GitLab SAST v15 (MR security widget)."""
import hashlib
import json
import os
from datetime import datetime, timezone

from . import __version__

GL_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
SARIF_LVL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _id(r):
    return hashlib.sha1(f"{r['area']}|{r.get('rule')}|{r['where']}|{r['what']}".encode()).hexdigest()


def markdown(path, meta, rows, patches):
    p0 = sum(1 for r in rows if r["prio"] == "P0")
    p1 = sum(1 for r in rows if r["prio"] == "P1")
    fixed = sum(1 for r in rows if r.get("status", "").startswith("fixed"))
    L = [f"# secagent report · `{meta['repo']}`", "",
         f"secagent {__version__} · judge: {meta['judge']} · dependencies: {meta['deps']} · "
         f"tools: {meta['tools']} · {meta['seconds']:.0f}s", "",
         f"**{p0} P0 · {p1} P1 · {len(rows)} findings** · {fixed} fixed by a proven patch", ""]
    if patches:
        L += ["**Patches**: " + " · ".join(f"`{p}`" for p in patches), ""]
    L += ["| Prio | Area | Where | Finding | Fix | Clock | Status |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append("| {prio} | {area} | `{where}` | {w} | {f} | {clock} | {s} |".format(
            w=r["what"].replace("|", "/")[:220], f=r["fix"].replace("|", "/")[:160], s=r.get("status", "open"), **r))
    L += ["", "_secagent never pushes to the main branch and never merges. A proven fix passed: syntax check, "
          "a re-run of the same tool that found the flaw, and the project's tests. Suggestions had no tests to "
          "prove them. A human reviews everything._"]
    _write(path, "\n".join(L) + "\n")


def as_json(path, meta, rows):
    clean = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
    for r in clean:
        r["id"] = _id(r)
        if "upgrade" in r and isinstance(r["upgrade"], tuple):
            r["upgrade"] = list(r["upgrade"])
    _write(path, json.dumps({"tool": "secagent", "version": __version__, **meta, "findings": clean}, indent=2))


def sarif(path, rows):
    rules, results = {}, []
    for r in rows:
        if not r.get("file"):   # code scanning rejects the whole file for one result without a location
            continue
        rid = str(r.get("rule") or r["area"])
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": rid},
                               "help": {"text": r["fix"] or rid}})
        res = {"ruleId": rid, "level": SARIF_LVL[r["sev"]],
               "message": {"text": f"[{r['prio']}] {r['what']}" + (f" · {r['clock']}" if r.get("clock") else "")},
               "partialFingerprints": {"secagent/v1": _id(r)}}
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": r["file"].replace(os.sep, "/")},
                                                      "region": {"startLine": max(1, int(r.get("line") or 1))}}}]
        results.append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "secagent", "version": __version__,
                                         "informationUri": "https://example.invalid/secagent",
                                         "rules": list(rules.values())}}, "results": results}]}
    _write(path, json.dumps(doc, indent=2))


def gitlab_sast(path, rows, started, ended):
    vulns = []
    for r in rows:
        if r.get("status", "").startswith("fixed"):
            continue
        v = {"id": _id(r), "category": "sast", "name": f"{r['area']}: {str(r.get('rule') or '')}"[:255],
             "message": r["what"][:255], "description": f"{r['what']}\n\nFix: {r['fix']}" + (f"\n\nClock: {r['clock']}" if r.get("clock") else ""),
             "severity": GL_SEV[r["sev"]], "confidence": "High" if r["area"] != "CODE" or "LLM" in r["what"] else "Medium",
             "scanner": {"id": "secagent", "name": "secagent"},
             "identifiers": [{"type": "secagent_rule", "name": str(r.get("rule") or r["area"]), "value": str(r.get("rule") or r["area"])}],
             "location": {"file": (r.get("file") or r["where"].split(":")[0]).replace(os.sep, "/"),
                          "start_line": max(1, int(r.get("line") or 1))}}
        if str(r.get("rule", "")).startswith("CVE-"):
            v["identifiers"].insert(0, {"type": "cve", "name": r["rule"], "value": r["rule"],
                                        "url": f"https://nvd.nist.gov/vuln/detail/{r['rule']}"})
        vulns.append(v)
    fmt = "%Y-%m-%dT%H:%M:%S"
    doc = {"version": "15.0.7", "vulnerabilities": vulns,
           "scan": {"analyzer": {"id": "secagent", "name": "secagent", "version": __version__, "vendor": {"name": "AI Factory"}},
                    "scanner": {"id": "secagent", "name": "secagent", "version": __version__, "vendor": {"name": "AI Factory"}},
                    "type": "sast", "status": "success",
                    "start_time": datetime.fromtimestamp(started, timezone.utc).strftime(fmt),
                    "end_time": datetime.fromtimestamp(ended, timezone.utc).strftime(fmt)}}
    _write(path, json.dumps(doc, indent=2))
