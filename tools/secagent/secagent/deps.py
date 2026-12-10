"""Dependencies in every ecosystem: inventory -> advisories -> priority P0..P3 with the patch clock.

Sources of advisories, in order of preference:
  1. an advisory file you pass (offline, e.g. a mirror or the demo data)
  2. --online: OSV.dev (all ecosystems) + CISA KEV (known exploited) + FIRST EPSS (exploit probability)
  3. osv-scanner, if installed (reads every lockfile it knows, offline database supported)
"""
import json
import os
import re
import urllib.request
from datetime import datetime, timezone

SLA_HOURS = {"P0": 24, "P1": 72, "P2": 14 * 24, "P3": None}
EXPOSED = ("internet", "untrusted-input")
SEV_OF_PRIO = {"P0": "critical", "P1": "high", "P2": "medium", "P3": "low"}


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])


def is_pre(v):
    """Pre-releases (rc, alpha, beta, dev) are never proposed as the upgrade target when a stable fix exists."""
    return bool(re.search(r"(?i)\d[.\-_]?(a|b|c|rc|alpha|beta|pre|preview|dev)\.?\d*\b", str(v)))


def vkey(v):
    nums = tuple(int(x) for x in re.findall(r"\d+", re.split(r"(?i)[.\-_]?(?:a|b|c|rc|alpha|beta|pre|preview|dev)\.?\d*$", str(v))[0]))
    return nums + (0,) * (6 - len(nums)) + ((0,) if is_pre(v) else (1,))


def pick_target(current, fixed):
    """Smallest stable fixed version above the one we run, same major when possible. None if there is no fix."""
    above = [f for f in fixed if f and f != "?" and vkey(f) > vkey(current or "0")] or [f for f in fixed if f and f != "?"]
    if not above:
        return None
    stable = [f for f in above if not is_pre(f)] or above
    same = [f for f in stable if vtuple(f)[:1] == vtuple(current or "0")[:1]]
    return sorted(same or stable, key=vkey)[0]


# --------------------------------------------------------------------------
# inventory: (ecosystem, name, version, file) from the lockfiles we can read without tools
# --------------------------------------------------------------------------
def inventory(root, walk):
    pins = []
    for p in walk(root):
        base, rel = os.path.basename(p), os.path.relpath(p, root)
        try:
            if base.startswith("requirements") and base.endswith(".txt"):
                for l in open(p, encoding="utf-8", errors="replace"):
                    m = re.match(r"\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?==([\w.\-+]+)", l.split("#")[0])
                    if m:
                        pins.append(("PyPI", m.group(1).lower(), m.group(3), rel))
            elif base == "Pipfile.lock":
                d = json.load(open(p))
                for sec in ("default", "develop"):
                    for n, v in d.get(sec, {}).items():
                        if str(v.get("version", "")).startswith("=="):
                            pins.append(("PyPI", n.lower(), v["version"][2:], rel))
            elif base in ("poetry.lock", "uv.lock", "pdm.lock", "Cargo.lock"):
                eco = "crates.io" if base == "Cargo.lock" else "PyPI"
                txt = open(p, encoding="utf-8", errors="replace").read()
                for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', txt):
                    pins.append((eco, m.group(1).lower() if eco == "PyPI" else m.group(1), m.group(2), rel))
            elif base == "package-lock.json":
                d = json.load(open(p))
                for k, v in (d.get("packages") or {}).items():
                    if k.startswith("node_modules/") and v.get("version"):
                        pins.append(("npm", k.split("node_modules/")[-1], v["version"], rel))
                for n, v in (d.get("dependencies") or {}).items() if not d.get("packages") else []:
                    if isinstance(v, dict) and v.get("version"):
                        pins.append(("npm", n, v["version"], rel))
            elif base == "go.mod":
                for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+v([\w.\-+]+)", open(p).read(), re.M):
                    pins.append(("Go", m.group(1), m.group(2), rel))
            elif base == "composer.lock":
                d = json.load(open(p))
                for v in d.get("packages", []) + d.get("packages-dev", []):
                    pins.append(("Packagist", v["name"], str(v["version"]).lstrip("v"), rel))
            elif base == "Gemfile.lock":
                for m in re.finditer(r"^    ([\w.\-]+) \(([\d][\w.\-]*)\)$", open(p).read(), re.M):
                    pins.append(("RubyGems", m.group(1), m.group(2), rel))
            elif base == "pom.xml":
                txt = open(p, encoding="utf-8", errors="replace").read()
                for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<$]+)</version>", txt):
                    pins.append(("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel))
            elif base == "packages.lock.json":
                d = json.load(open(p))
                for fw in d.get("dependencies", {}).values():
                    for n, v in fw.items():
                        if v.get("resolved"):
                            pins.append(("NuGet", n, v["resolved"], rel))
        except (OSError, ValueError, KeyError, AttributeError):
            continue
    seen, out = set(), []
    for x in pins:
        if x[:3] not in seen:
            seen.add(x[:3])
            out.append(x)
    return out


# --------------------------------------------------------------------------
# advisories
# --------------------------------------------------------------------------
def from_file(path, pins):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    by = {(n.lower(), v) for _, n, v, _ in pins}
    out = []
    for x in data.get("advisories", []):
        for (n, v) in by:
            if n == x["package"].lower() and vtuple(v) < vtuple(x["vulnerable_below"]):
                out.append({**x, "version": v})
    return out


KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")  # CISA's own mirror


def _get(url, body=None, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", "User-Agent": "secagent"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def online(pins):
    """Advisories from OSV.dev (every ecosystem). If OSV is unreachable (closed network, proxy), fall back to the
    PyPI JSON API, which serves the same OSV data for Python packages. Returns (advisories, source label)."""
    try:
        return enrich(_osv(pins), pins), "OSV.dev"
    except Exception as e:  # noqa: BLE001
        py = [p for p in pins if p[0] == "PyPI"]
        if not py:
            raise
        return enrich(_pypi(py), py), f"PyPI advisory API (OSV unreachable: {type(e).__name__})"


def _osv(pins):
    q = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v, _ in pins]}
    results = []
    for i in range(0, len(q["queries"]), 500):
        results += _get("https://api.osv.dev/v1/querybatch", {"queries": q["queries"][i:i + 500]}, timeout=30).get("results", [])
    out, cache = [], {}
    for (eco, n, ver, _), res in zip(pins, results):
        for v in res.get("vulns", []):
            full = cache.get(v["id"]) or _get(f"https://api.osv.dev/v1/vulns/{v['id']}")
            cache[v["id"]] = full
            cves = [a for a in full.get("aliases", []) + [full["id"]] if a.startswith("CVE-")]
            fixed = sorted({e["fixed"] for a in full.get("affected", []) for r in a.get("ranges", [])
                            if r.get("type") in ("ECOSYSTEM", "SEMVER")  # GIT ranges name commits
                            for e in r.get("events", []) if "fixed" in e}, key=vtuple)
            label = str(full.get("database_specific", {}).get("severity", "")).upper()
            out.append({"id": cves[0] if cves else full["id"], "package": n, "ecosystem": eco, "version": ver,
                        "fixed": fixed or ["?"], "cvss": {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5,
                                                          "LOW": 3.0}.get(label, 5.0),
                        "epss": 0.0, "kev": False, "published": full.get("published", ""),
                        "summary": (full.get("summary") or full.get("details", ""))[:100], "function": None,
                        "malicious": _malicious(full["id"], (full.get("summary") or "") + " " + (full.get("details") or ""))})
    return out


def _pypi(pins):
    """PyPI's JSON API lists the known vulnerabilities of a release (OSV data, PYSEC/GHSA ids, fixed versions).
    Publication dates come from the PyPA advisory database when the advisory has a PYSEC id."""
    from concurrent.futures import ThreadPoolExecutor

    def one(pin):
        eco, n, ver, _ = pin
        try:
            return pin, _get(f"https://pypi.org/pypi/{n}/{ver}/json", timeout=30).get("vulnerabilities", [])
        except Exception:  # noqa: BLE001
            return pin, []
    out = []
    with ThreadPoolExecutor(8) as ex:
        for (eco, n, ver, _), vulns in ex.map(one, pins):
            seen = {}
            for v in vulns:
                if v.get("withdrawn"):
                    continue
                ids = [v["id"]] + list(v.get("aliases") or [])
                key = next((a for a in ids if a.startswith("CVE-")), v["id"])
                cur = seen.setdefault(key, {"id": key, "package": n, "ecosystem": eco, "version": ver, "fixed": set(),
                                            "cvss": 5.0, "epss": 0.0, "kev": False, "published": "", "function": None,
                                            "summary": "", "pysec": ""})
                cur["fixed"] |= set(v.get("fixed_in") or [])
                raw = re.sub(r"[#*`>]+|\s+", " ", v.get("summary") or v.get("details") or "").strip()
                raw = re.sub(r"^(Impact|Summary|Description|Details)\s+", "", raw)
                cur["summary"] = cur["summary"] or raw[:110]
                cur["malicious"] = cur.get("malicious") or _malicious(v["id"], raw)
                cur["pysec"] = cur["pysec"] or next((a for a in ids if a.startswith("PYSEC-")), "")
            for a in seen.values():
                a["fixed"] = sorted(a["fixed"], key=vtuple) or ["?"]
                if a["pysec"]:
                    a["published"] = _pysec_published(n, a["pysec"])
                out.append(a)
    return out


def _malicious(adv_id, text):
    """OSV 'MAL-' records and advisories that describe a trojanized release (supply-chain attack), not a bug."""
    t = text.lower()
    return adv_id.startswith("MAL-") or bool(re.search(
        r"(releases?|versions?|packages?|wheels?) (of \S+ )?(contain(ed|s)?|includ(ed|es)|ship(ped|s)) (a |an )?"
        r"(malicious|crypto ?miner|backdoor|malware)|\btrojani[sz]ed\b|\bcompromised (release|version|package)s?\b|"
        r"\bsupply[- ]chain attack\b|\bmalicious (package|release|version)s?\b", t))


_META = {}


def registry_meta(eco, name):
    """Release dates (and yanked flags) straight from the registry: {version: (iso_date, yanked, reason)}."""
    key = (eco, name)
    if key in _META:
        return _META[key]
    out = None
    try:
        if eco == "PyPI":
            d = _get(f"https://pypi.org/pypi/{name}/json", timeout=30)
            out = {}
            for ver, files in (d.get("releases") or {}).items():
                if files:
                    first = min(f.get("upload_time_iso_8601") or f.get("upload_time") or "" for f in files)
                    out[ver] = (first, all(f.get("yanked") for f in files), next((f.get("yanked_reason") for f in files if f.get("yanked_reason")), ""))
        elif eco == "npm":
            d = _get(f"https://registry.npmjs.org/{name}", timeout=30)
            out = {v: (t, False, "") for v, t in (d.get("time") or {}).items() if v not in ("created", "modified")}
            for v, meta in (d.get("versions") or {}).items():
                if meta.get("deprecated") and v in out:
                    out[v] = (out[v][0], False, "deprecated: " + str(meta["deprecated"])[:80])
    except Exception:  # noqa: BLE001
        out = None
    _META[key] = out
    return out


def release_checks(advs, pins):
    """1) the clock starts when the FIX was released (registry date of the target version), not when an advisory
          database (re)published its record;  2) a pinned release that the registry pulled or yanked is a
          supply-chain alarm in itself (compromised releases are deleted, so advisory lookups for them come back empty)."""
    for a in advs:
        lo = _text_lower_bound(a)
        if lo and vkey(lo) > vkey(a.get("version") or "0"):
            a["text_says_from"] = lo
        target = pick_target(a.get("version"), a.get("fixed", []))
        a["target"] = target
        if target is None:
            a["no_patch"] = True
            continue
        meta = registry_meta(a.get("ecosystem", "PyPI"), a["package"])
        if meta and target in meta and meta[target][0]:
            a["patch_date"] = meta[target][0][:10]
            a["patched_hours_ago"] = _hours_since(meta[target][0])
    for eco, n, v, _ in pins:
        if eco not in ("PyPI", "npm"):
            continue
        meta = registry_meta(eco, n)
        if not meta:
            continue
        later = sorted((x for x in meta if vkey(x) > vkey(v) and not is_pre(x) and not meta[x][1]), key=vkey)
        if v not in meta:
            clean, why = _first_clean(n, later) if eco == "PyPI" else ((later[:1] or [None])[0], None)
            adv = {"id": "PULLED-RELEASE", "package": n, "ecosystem": eco, "version": v, "fixed": [clean] if clean else ["?"],
                   "target": clean, "cvss": 8.0, "epss": 0.0, "kev": False, "published": "", "pulled": True, "function": None,
                   "summary": f"{n} {v} no longer exists on {eco}: registries delete releases that were compromised "
                              "(malware) or badly broken. Find out which before anything else"}
            if why:   # a neighbouring release carries the advisory that explains the deletion
                adv.update({"id": why["id"], "malicious": True,
                            "summary": f"{n} {v} was deleted from {eco}. {why['summary']}"})
            advs.append(adv)
        elif meta[v][1] or meta[v][2]:
            advs.append({"id": "YANKED-RELEASE", "package": n, "ecosystem": eco, "version": v, "fixed": later[:1] or ["?"],
                         "target": (later[:1] or [None])[0], "cvss": 6.0, "epss": 0.0, "kev": False, "published": "",
                         "pulled": True, "function": None,
                         "malicious": _malicious("", meta[v][2] or ""),
                         "summary": f"{n} {v} was withdrawn by its maintainers" + (f" ({meta[v][2]})" if meta[v][2] else "")})
    return advs


def _first_clean(name, later):
    """The next releases tell why a deleted one disappeared: their advisories cover version ranges.
    Returns (first later release with no advisory, malicious advisory that covers the range or None)."""
    why = None
    for cand in later[:8]:
        try:
            vulns = _get(f"https://pypi.org/pypi/{name}/{cand}/json", timeout=30).get("vulnerabilities", [])
        except Exception:  # noqa: BLE001
            return cand, why
        for x in vulns:
            text = re.sub(r"\s+", " ", (x.get("summary") or "") + " " + (x.get("details") or "")).strip()
            if not why and _malicious(x["id"], text):
                ids = [x["id"]] + list(x.get("aliases") or [])
                why = {"id": next((i for i in ids if i.startswith(("CVE-", "PYSEC-", "MAL-"))), x["id"]), "summary": text[:140]}
        if not vulns:
            return cand, why
    return (later[:1] or [None])[0], why


def _text_lower_bound(a):
    """When the feed lists no fixed version (often: no usable range at all), the advisory text may still say
    where the flaw starts ("From version 2.54.0 to before 2.55.0", "Ray 2.52.0 contains ...")."""
    if [f for f in a.get("fixed", []) if f and f != "?"]:
        return None
    t = a.get("summary") or ""
    m = (re.search(r"(?i)\bfrom (?:version )?v?(\d+\.\d+(?:\.\d+)?)\b[^.]{0,40}?\b(?:to|until|through)\b", t)
         or re.search(r"(?i)\bversions? v?(\d+\.\d+(?:\.\d+)?) (?:through|to|and later)\b", t)
         or re.search(r"(?i)\b(?:starting|beginning) (?:in|with|from) (?:version )?v?(\d+\.\d+(?:\.\d+)?)", t)
         or re.search(rf"(?i)\b{re.escape(a.get('package', '#'))}\s+v?(\d+\.\d+(?:\.\d+)?) (?:contains|introduced|adds)\b", t))
    return m.group(1) if m else None


def _hours_since(iso):
    t = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return int((datetime.now(timezone.utc) - t).total_seconds() // 3600)


def _pysec_published(name, pysec):
    try:
        url = f"https://raw.githubusercontent.com/pypa/advisory-database/main/vulns/{name.lower()}/{pysec}.yaml"
        req = urllib.request.Request(url, headers={"User-Agent": "secagent"})
        with urllib.request.urlopen(req, timeout=20) as r:
            for line in r.read().decode("utf-8", "replace").splitlines():
                if line.startswith("published:"):
                    return line.split(":", 1)[1].strip().strip("'\"")
    except Exception:  # noqa: BLE001
        pass
    return ""


def enrich(advs, pins=None):
    """Add what makes a flaw urgent: known exploited (CISA KEV), exploit probability (FIRST EPSS), hours since the fix.
    Each source is optional: what cannot be reached is reported, never guessed."""
    kev, notes = None, []
    for url in KEV_URLS:
        try:
            kev = {v["cveID"] for v in _get(url)["vulnerabilities"]}
            break
        except Exception:  # noqa: BLE001
            continue
    if kev is None:
        notes.append("KEV unreachable")
    cves = sorted({a["id"] for a in advs if a["id"].startswith("CVE-")})
    epss, epss_ok = {}, True
    for i in range(0, len(cves), 100):
        try:
            for d in _get("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 100]), timeout=20).get("data", []):
                epss[d["cve"]] = float(d["epss"])
        except Exception:  # noqa: BLE001
            epss_ok = False
            break
    if cves and not epss_ok:
        notes.append("EPSS unreachable")
    for a in advs:
        a["kev"] = bool(kev) and a["id"] in kev
        a["epss"] = epss.get(a["id"], a.get("epss", 0.0))
        a["epss_known"] = epss_ok
    date_clock(advs)
    if pins is not None:
        release_checks(advs, pins)
    enrich.notes = notes
    return advs


enrich.notes = []


def date_clock(advs):
    """Offline: start the clock at the advisory's publication date when no fix release date is known.
    (With --online, release_checks replaces it with the registry date of the fixed version.)"""
    for a in advs:
        if a.get("published") and not a.get("patched_hours_ago"):
            try:
                a["patched_hours_ago"] = _hours_since(a["published"])
                a["_clock_from_advisory"] = True
            except ValueError:
                pass
    return advs


# --------------------------------------------------------------------------
# policy: the order of these rules IS the policy. Change it in one place.
# --------------------------------------------------------------------------
def prioritize(adv, inv):
    exp = inv.get("exposure", "internal")
    if adv.get("malicious"):
        return "P0", "MALICIOUS RELEASE (supply-chain attack): treat every machine that installed it as compromised"
    if adv.get("pulled"):
        return "P1", "release pulled/withdrawn by the registry or its maintainers"
    if adv.get("text_says_from") and not adv.get("kev"):
        return "P3", (f"probably not affected: the advisory text says it starts at {adv['text_says_from']} and the feed "
                      "gives no version range. Verify, then record it")
    if adv.get("function") and inv.get("uses") and adv["function"] not in inv["uses"]:
        return "P3", f"not reachable: we never call {adv['function']}() (record as VEX 'not affected')"
    if exp == "dev-only":
        return "P3", "dev-only (notebooks, tooling): next cycle, not an emergency"
    if adv.get("no_patch") and exp in EXPOSED:
        return "P1" if not adv["kev"] else "P0", "NO PATCH EXISTS and the service is exposed: mitigation is the only protection"
    if adv["kev"] and exp in EXPOSED:
        return "P0", "KNOWN EXPLOITED (CISA KEV) on an exposed service"
    if adv["epss"] >= 0.5 and exp in EXPOSED:
        return "P0", f"EPSS {adv['epss']:.2f} on an exposed service"
    if adv["kev"]:
        return "P1", "known exploited (CISA KEV), internal service: internal is not a firewall"
    if adv["cvss"] >= 9 and exp in EXPOSED:
        return "P1", f"critical and it processes {'internet traffic' if exp == 'internet' else 'untrusted files'}"
    if adv["epss"] >= 0.1 and exp in EXPOSED:
        return "P1", f"EPSS {adv['epss']:.2f} on an exposed service"
    if adv["cvss"] >= 9:
        return "P1", "critical on an internal service (internal is not a firewall)"
    return "P2", "deployed, lower likelihood"


def clock(adv, prio):
    sla = SLA_HOURS[prio]
    if sla is None:
        return "next cycle"
    if adv.get("text_says_from"):
        return "verify: probably not affected"
    if adv.get("no_patch"):
        return f"no patch exists: mitigate within {sla}h"
    if adv.get("pulled") and adv.get("patched_hours_ago") is None:
        return f"{sla}h SLA from now"
    if adv.get("patched_hours_ago") is None and "published" in adv and not adv.get("published"):
        return f"{sla}h SLA (patch date unknown)"
    left = sla - int(adv.get("patched_hours_ago") or 0)
    span = f"{abs(left) // 24} days" if abs(left) >= 72 else f"{abs(left)}h"
    since = (f" · fix out since {adv['patch_date']}" if adv.get("patch_date")
             else " · from the advisory date" if adv.get("_clock_from_advisory") else "")
    return (f"OVERDUE by {span}" if left < 0 else f"{span} left") + since


def locate(rows, pins, root):
    """Dependency rows with the manifest file and line of their pin, where a manifest pins them.

    Code scanning (SARIF) rejects a whole upload when one result has no location, and a reader
    wants the line to change anyway.
    """
    files = {}
    for _eco, name, version, rel in pins:
        files.setdefault((name.lower(), version), rel)
    out = []
    for r in rows:
        name, version = (r.get("upgrade") or (None, None))[:2]
        rel = files.get((str(name).lower(), version)) if name else None
        line = _pin_line(os.path.join(root, rel), name) if rel else 0
        out.append({**r, "file": rel, "line": line} if rel and line else r)
    return out


def _pin_line(path, name):
    """1-based line of the first line naming the package, 0 if none (or the file is unreadable)."""
    pat = re.compile(rf"(?i)(^|[\s\"'/])({re.escape(name)})([\s\"'\[=<>~!@:]|$)")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if pat.search(line.split("#")[0]):
                    return n
    except OSError:
        return 0
    return 0


def rows(advs, exposure):
    out = []
    for x in advs:
        inv = exposure.get(x["package"]) or exposure.get(x["package"].lower()) or {"exposure": "internal"}
        if isinstance(inv, str):
            inv = {"exposure": inv}
        prio, why = prioritize(x, inv)
        target = x.get("target") if "target" in x else pick_target(x.get("version"), x.get("fixed", []))
        if x.get("malicious"):
            fix = (f"upgrade to {target or 'a clean release'}, reinstall from scratch, and rotate every secret "
                   "that was on the machines that installed it")
        elif x.get("pulled"):
            fix = f"find out why it was pulled; move to {target or 'a release that still exists'}"
        elif not target:
            fix = ("no patch exists: mitigate (keep it off any network it does not need, require authentication "
                   "in front of it, or remove it) and watch for a fix")
        elif is_pre(target):
            fix = f"upgrade to {target} (a pre-release: no stable release fixes it yet)"
        else:
            fix = f"upgrade to {target} (smallest stable fixed version, same major when possible)"
        target = target or "?"
        out.append({"prio": prio, "sev": SEV_OF_PRIO[prio], "area": "DEPS",
                    "where": f"{x['package']}=={x.get('version', '?')}", "file": "", "line": 0,
                    "rule": x["id"], "what": f"{x['id']}: {x.get('summary', '')} · {why}",
                    "fix": fix if prio != "P3" else "next cycle / record as not affected",
                    "clock": clock(x, prio), "upgrade": (x["package"], x.get("version"), target, x.get("ecosystem", ""))})
    return out
