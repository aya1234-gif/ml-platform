"""Judge: an LLM decides whether each code finding is real, reading the tools' own rule docs and the code.

One call per place in the code, carrying every tool's hit on it. Only CODE findings are judged;
secrets, exposure, agent settings and configuration are facts the tool states, not judgment calls.
A place that holds a secret is never sent, and secret lines are removed from every code window.

The answer must be exactly REAL or FALSE_ALARM. Anything else (no model, over budget, refusal,
cut off, unreadable, call failed) leaves the finding UNJUDGED with the reason: visible, at the
tool's severity, never silently dropped.
"""

from __future__ import annotations

import os

from . import tooldocs
from .finding import FACT, JUDGED_AREAS, SEV_ORDER, UNJUDGED, Finding
from .llm import LLM
from .redact import window

MAX_TOKENS = (
    2000  # adaptive thinking counts against this; the JSON answer itself is short
)
EFFORT = "low"
HELP_CHARS = 700
VERDICTS = ("REAL", "FALSE_ALARM")

QUESTION = """REAL: data from outside the program (a user, a request, a file, a message, another system) can reach \
the flagged code and cause harm, or the code is dangerous whatever its input.
FALSE_ALARM: only constants or trusted values reach it, or the code already makes it safe.
Answer with JSON only: {"verdict": "REAL" or "FALSE_ALARM", "why": "<one short sentence>"}"""


def judge_all(
    findings: list[Finding], root: str, llm, budget: int, secret_at: dict | None = None
) -> list[Finding]:
    """Every finding with a verdict and the reason; the worst code findings are judged first, up to budget.

    secret_at: per file, the lines holding a secret (default: from these findings); pass the lines from
    every hit, ignored ones included, so ignoring a secret never un-hides it from the LLM.
    """
    secret_at = secret_lines(findings) if secret_at is None else secret_at
    sources: dict[str, str | None] = {}
    judged = 0
    out: list[Finding | None] = [None] * len(findings)
    rank = {sev: n for n, sev in enumerate(SEV_ORDER)}
    worst_first = sorted(
        range(len(findings)), key=lambda i: rank.get(findings[i].severity, len(rank))
    )
    for i in worst_first:
        f = findings[i]
        if f.area not in JUDGED_AREAS or f.secret:
            out[i] = f.with_(
                verdict=FACT,
                why=f"{f.area.lower()} finding reported by {', '.join(f.tools)}",
            )
            continue
        if llm is None or not llm.active:
            reason = (
                f"no LLM ({llm.last_error})"
                if llm is not None and llm.last_error
                else "no LLM"
            )
            out[i] = f.with_(verdict=UNJUDGED, why=f"{reason}: tool severity stands")
            continue
        if judged >= budget:
            out[i] = f.with_(
                verdict=UNJUDGED,
                why=f"over the judge budget ({budget} per run): tool severity stands",
            )
            continue
        if f.file not in sources:
            sources[f.file] = _read(root, f.file)
        src = sources[f.file]
        if src is None:
            out[i] = f.with_(
                verdict=UNJUDGED, why="source not readable: tool severity stands"
            )
            continue
        judged += 1
        verdict, why = judge_one(f, src, llm, secret_at.get(f.file, frozenset()))
        out[i] = f.with_(verdict=verdict, why=why)
    return out


def judge_one(f: Finding, src: str, llm, secret_lines=frozenset()) -> tuple[str, str]:
    """One call; (REAL | FALSE_ALARM | UNJUDGED, why)."""
    reply = llm.complete(
        prompt(f, src, secret_lines), max_tokens=MAX_TOKENS, effort=EFFORT
    )
    if reply.error:
        return UNJUDGED, f"LLM call failed ({reply.error}): tool severity stands"
    if reply.stop_reason == "refusal":
        return UNJUDGED, "LLM declined to judge this one: tool severity stands"
    if reply.stop_reason == "max_tokens":
        return UNJUDGED, "LLM answer cut off: tool severity stands"
    answer = LLM.json_of(reply.text) or {}
    verdict = str(answer.get("verdict", "")).strip().upper()
    if verdict not in VERDICTS:
        return UNJUDGED, "unreadable LLM answer: tool severity stands"
    return verdict, "LLM: " + " ".join(str(answer.get("why", "")).split())[:200]


def prompt(f: Finding, src: str, secret_lines=frozenset()) -> str:
    """Rule ids and the tools' rule docs outside the untrusted block; tool messages and code inside it."""
    code, first, last = window(src, f.line, secret_lines)
    return (
        f"Security tools flagged {f.file}, line {f.line}. Decide whether it is a real problem in this code.\n\n"
        f"What the tools' rules look for (their documentation):\n{rule_docs(f)}\n\n"
        "<untrusted>\n"
        f"Tool messages:\n{tool_messages(f)}\n\n"
        f"Code ({f.file}, lines {first}-{last}; the flagged line is marked >>):\n{code}\n"
        "</untrusted>\n\n" + QUESTION
    )


def rule_docs(f: Finding) -> str:
    """Each tool's rule id, CWE, severity and its own documentation: text from the tools, not the repo."""
    docs = []
    for h in f.hits:
        facts = [h.tool, h.rule, ", ".join(h.cwe), f"severity {h.severity}"]
        if h.confidence:
            facts.append(f"confidence {h.confidence}")
        docs.append("- " + " · ".join(x for x in facts if x))
        text = h.help or tooldocs.describe(
            h.tool, h.rule
        )  # Bandit's SARIF has no help text
        if text:
            docs.append("  " + " ".join(text.split())[:HELP_CHARS])
        if h.help_uri:
            docs.append(f"  {h.help_uri}")
    return "\n".join(docs)


def tool_messages(f: Finding) -> str:
    """What each tool said about this place; may quote repo text, so it belongs inside <untrusted>."""
    return "\n".join(f"- {h.tool}: {' '.join(h.message.split())[:400]}" for h in f.hits)


def secret_lines(findings: list[Finding]) -> dict[str, frozenset[int]]:
    """Per file, the lines some tool said hold a secret: removed from every code window."""
    lines: dict[str, set[int]] = {}
    for f in findings:
        for h in f.hits:
            if h.secret:
                lines.setdefault(h.file, set()).update(
                    range(h.line, max(h.line, h.end_line) + 1)
                )
    return {k: frozenset(v) for k, v in lines.items()}


def _read(root: str, rel: str) -> str | None:
    path = os.path.realpath(os.path.join(root, rel))
    if not path.startswith(os.path.realpath(root) + os.sep):
        return None  # a path from tool output must stay inside the repo
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None
