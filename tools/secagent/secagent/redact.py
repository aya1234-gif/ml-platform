"""Keep secret values out of everything secagent writes or sends: reports, SARIF, LLM prompts.

Two layers. Lines a tool marked as holding a secret are dropped from code windows outright.
Every other line still goes through a scrub for well-known token shapes, so a secret that no
tool reported (gitleaks not installed, an unusual file) is masked anyway.
"""

from __future__ import annotations

import re

from .finding import mask

TOKEN = re.compile(
    r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bhf_[A-Za-z0-9]{30,}"
    r"|\bsk-[A-Za-z0-9_\-]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|\bAIza[0-9A-Za-z_\-]{35}"
    r"|\b[a-z]{2,8}_live_[A-Za-z0-9]{12,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
)
LITERAL = re.compile(r"""(['"])([^'"\s]{8,})\1""")
REDACTED_LINE = "[line removed: it holds a secret]"


def scrub(text: str) -> str:
    """Mask anything shaped like a known token."""
    return TOKEN.sub(lambda m: mask(m.group(0)), text or "")


def scrub_literals(text: str) -> str:
    """For text a tool said holds a secret: mask token shapes and every quoted literal of 8+ characters."""
    return LITERAL.sub(lambda m: m.group(1) + mask(m.group(2)) + m.group(1), scrub(text))


def window(
    src: str, line: int, secret_lines=frozenset(), before: int = 15, after: int = 10
) -> tuple[str, int, int]:
    """Numbered lines around `line`, the flagged one marked >>, secret lines removed, the rest scrubbed.

    Returns the text and the first and last line numbers shown.
    """
    lines = src.splitlines()
    first = max(1, line - before)
    last = min(len(lines), line + after)
    out = []
    for n in range(first, last + 1):
        text = REDACTED_LINE if n in secret_lines else scrub(lines[n - 1])
        out.append(f"{'>>' if n == line else '  '}{n:5d}  {text}")
    return "\n".join(out), first, last
