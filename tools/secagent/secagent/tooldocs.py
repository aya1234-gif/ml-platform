"""A tool's own explanation of a rule, for tools whose SARIF leaves it out.

Bandit's SARIF gives a rule id and a URL the judge cannot open; the text lives in Bandit itself
(each plugin's docstring, each blacklist entry's message). It is the tool's documentation, not text
from the scanned repository, so the judge may read it outside the untrusted block.
"""

from __future__ import annotations

import functools
import re
import sys
import warnings

_RST = re.compile(r"\*\*|``|\.\. \w+::[^\n]*|^\s*[=\-~^]{3,}\s*$", re.MULTILINE)
_STOP = (":Example:", "**Config Options:**", ".. seealso::", "**Example:**")


@functools.cache
def describe(tool: str, rule: str) -> str:
    """The rule's documentation from the installed tool, or "" when the tool is not importable."""
    if tool != "bandit":
        return ""
    try:
        with (
            warnings.catch_warnings()
        ):  # Bandit's plugin loader warns about its own stevedore call
            warnings.simplefilter("ignore", DeprecationWarning)
            from bandit.core import extension_loader
    except ImportError:
        return ""
    manager = extension_loader.MANAGER
    entry = manager.blacklist_by_id.get(rule)
    if entry:
        names = ", ".join(entry.get("qualnames", [])[:6])
        message = entry["message"].replace("{name}", "this")
        return f"{entry['name']}: flags {names}. {message}"
    plugin = manager.plugins_by_id.get(rule)
    if plugin is None:
        return ""
    module = sys.modules.get(plugin.plugin.__module__)
    return _summary(plugin.plugin.__doc__ or getattr(module, "__doc__", None) or "")


def _summary(doc: str) -> str:
    """A plugin docstring up to its examples and config section, as one plain paragraph."""
    for stop in _STOP:
        doc = doc.split(stop, 1)[0]
    return " ".join(_RST.sub("", doc).split())
