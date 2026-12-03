"""The session scratch variable is not the gateway's name.

The self-kill floor reads the product name as text. ``$KIROCREW_SCRATCH`` carries
that text in its NAME, so ``pkill -f "$KIROCREW_SCRATCH/run.sh"`` (stopping the
session's own background jobs) was refused as a kill of the gateway. The variable
holds the session's own scratch directory, never the gateway's name or binary.

Only the exact, upper-case read forms ``$KIROCREW_SCRATCH`` and
``${KIROCREW_SCRATCH}`` are masked, and only while no other ``kirocrew_`` text sits
in the command. Any assignment, ``export``, ``read``, ``declare``, parameter
modifier (``${KIROCREW_SCRATCH:=x}``) or computed name leaves such text behind, so
the command is judged exactly as before. Every other ``KIROCREW_*`` variable
(``$KIROCREW_HOME``, ``$KIROCREW_BIN``) is unchanged: those can name the product.

shortcut: a value planted by code the command fetches at run time (``eval`` of a
remote body) is not visible to text matching; the floor never saw that either.
"""

from __future__ import annotations

import re

_SCRATCH_READ_RE = re.compile(r"\$(?:KIROCREW_SCRATCH(?![A-Za-z0-9_])|\{KIROCREW_SCRATCH\})")
_QUOTE_JUNK_RE = re.compile(r"[\"'\\\n]")
_NAME_FRAGMENT = "kirocrew_"


def _blank(match: "re.Match[str]") -> str:
    """The same-width stand-in, so every offset the diagnostic reports stays valid.

    A name cannot start with a digit, so no assignment in the command can bind it.
    """
    text = match.group(0)
    return "${" + "0" * (len(text) - 3) + "}" if text[1] == "{" else "$" + "0" * (len(text) - 1)


def mask_scratch_var_reads(lower: str, raw_text: "str | None") -> "tuple[str, str | None]":
    """``(lower, raw_text)`` with each plain scratch-variable read blanked, or unchanged.

    Needs the command as submitted: bash variable names are case-sensitive, and
    *lower* has lost the case. Returns both unchanged when *raw_text* is absent or is
    not the same text at the same width.
    """
    if raw_text is None or len(raw_text) != len(lower) or raw_text.lower() != lower:
        return lower, raw_text
    masked = _SCRATCH_READ_RE.sub(_blank, raw_text)
    if masked == raw_text:
        return lower, raw_text
    # ``kirocrew_`` left over (an assignment, a modifier, a split-quote spelling) means
    # the command does more with the name than read it: keep the strict reading.
    if _NAME_FRAGMENT in _QUOTE_JUNK_RE.sub("", masked).lower():
        return lower, raw_text
    return masked.lower(), masked
