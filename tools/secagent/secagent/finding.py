"""What the tools found, as one shape: a Hit is one tool's result, a Finding is one place in the code.

Every tool that flags the same file and line lands on the same Finding, so the judge sees
Semgrep's and Bandit's view of a line together and the report counts it once.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace

SEV_ORDER = ("critical", "high", "medium", "low", "info")

# When tools disagree on what a place is, the more urgent reading wins.
AREAS = ("SECRETS", "EXPOSURE", "AGENTS", "CODE", "CONFIG", "IMAGE")

UNJUDGED = "UNJUDGED"  # the judge did not decide (no LLM, budget, refusal, unreadable answer): tool severity stands
# Weakness classes where input reaching the code runs it or reaches what it must not: path traversal,
# command and code injection, SQL injection, deserialization, XXE, SSRF, template injection.
DANGEROUS_CWE = frozenset(
    f"CWE-{n}" for n in (22, 77, 78, 89, 94, 95, 502, 611, 918, 1336)
)
FACT = "FACT"  # a configuration, exposure, agent-settings or secret finding: true as stated, nothing to judge
JUDGED_AREAS = (
    "CODE",
)  # "can outside input reach this?" is the question the judge answers


def worst(severities) -> str:
    """The most severe of the given labels; "info" when there are none."""
    ranks = [SEV_ORDER.index(s) for s in severities if s in SEV_ORDER]
    return SEV_ORDER[min(ranks)] if ranks else "info"


def mask(secret: str) -> str:
    """Show a secret's kind, never its value: ``ghp_…(40 chars)``."""
    s = (secret or "").strip()
    if not s:
        return ""
    keep = 4 if len(s) >= 12 else 0
    return f"{s[:keep]}…({len(s)} chars)"


def fingerprint(text: str) -> str:
    """A short stable hash, so a secret can be matched across runs without being stored."""
    return hashlib.sha256((text or "").strip().encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Hit:
    """One tool result at one place, with the tool's own explanation of the rule."""

    tool: str
    rule: str
    file: str
    line: int
    message: str
    severity: str = "medium"
    area: str = "CODE"
    help: str = ""
    help_uri: str = ""
    cwe: tuple[str, ...] = ()
    confidence: str = ""
    snippet: str = ""  # masked for secrets
    match: str = ""  # what proof re-finds: the flagged text, or a secret's fingerprint
    fix: str = ""  # the tool's own autofix, when it ships one
    fix_region: tuple[
        int, ...
    ] = ()  # what the autofix replaces: start line, start col, end line, end col
    end_line: int = 0  # last line of the flagged region, when the tool gives one
    secret: bool = False  # the flagged text holds a secret value (already masked here)


@dataclass(frozen=True)
class Finding:
    """One place in the code and every tool hit on it; the judge and the fixer fill the rest."""

    file: str
    line: int
    hits: tuple[Hit, ...]
    verdict: str = UNJUDGED
    why: str = ""
    fixed: bool = False
    fix_note: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return worst(h.severity for h in self.hits)

    @property
    def area(self) -> str:
        present = {h.area for h in self.hits}
        return next((a for a in AREAS if a in present), "CODE")

    @property
    def tools(self) -> tuple[str, ...]:
        return tuple(sorted({h.tool for h in self.hits}))

    @property
    def dangerous(self) -> bool:
        """A tool tied this place to a weakness where outside input runs code or reaches what it must not."""
        return any(c in DANGEROUS_CWE for h in self.hits for c in h.cwe)

    @property
    def secret(self) -> bool:
        """Some hit here holds a secret: this place's code never goes to an LLM."""
        return any(h.secret for h in self.hits)

    def with_(self, **changes) -> Finding:
        """A copy with the given fields changed."""
        return replace(self, **changes)
