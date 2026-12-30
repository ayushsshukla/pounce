"""Parsing helpers shared by roles and architectures.

Models return prose that wraps the structured bit we actually want — a JSON
object inside a fenced block, or a ``Thought/Action/Observation`` step. These
helpers extract that bit tolerantly, because a parser that rejects a slightly
off-format reply would turn a good answer into a dead run.
"""
from __future__ import annotations

import json
import re
from typing import Any

__all__ = [
    "extract_json",
    "extract_json_object",
    "extract_code_block",
    "ReActParse",
    "parse_react_step",
]

_FENCE = re.compile(r"```(?:[a-zA-Z0-9_+-]*)\n(.*?)```", re.DOTALL)


def extract_code_block(text: str, *, prefer_lang: str | None = None) -> str | None:
    """Return the content of the first fenced code block, if any.

    When ``prefer_lang`` is given, a fence tagged with that language wins over
    an untagged one; otherwise the first fence is returned.
    """
    if prefer_lang:
        tagged = re.compile(
            rf"```{re.escape(prefer_lang)}[^\n]*\n(.*?)```", re.DOTALL | re.IGNORECASE
        )
        match = tagged.search(text)
        if match:
            return match.group(1).strip()
    match = _FENCE.search(text)
    return match.group(1).strip() if match else None


def _balanced_span(text: str, open_ch: str, close_ch: str) -> str | None:
    """Return the first balanced ``open_ch``..``close_ch`` span in ``text``."""
    start = text.find(open_ch)
    if start == -1:
        return None
    depth = 0
    in_string = False
    escape = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == open_ch:
            depth += 1
        elif char == close_ch:
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return None


def extract_json(text: str) -> Any | None:
    """Best-effort: pull the first JSON value out of a model reply.

    Tries, in order: a ```json fenced block, then any fenced block, then the
    first balanced ``{...}`` object, then the first balanced ``[...]`` array.
    Returns the decoded value, or ``None`` if nothing parses.
    """
    candidates: list[str] = []
    fenced = extract_code_block(text, prefer_lang="json")
    if fenced:
        candidates.append(fenced)

    obj = _balanced_span(text, "{", "}")
    if obj:
        candidates.append(obj)
    arr = _balanced_span(text, "[", "]")
    if arr:
        candidates.append(arr)

    candidates.append(text.strip())

    for candidate in candidates:
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Like :func:`extract_json` but return a value only when it is an object."""
    value = extract_json(text)
    return value if isinstance(value, dict) else None


# --------------------------------------------------------------------------- #
# ReAct step parsing
# --------------------------------------------------------------------------- #
class ReActParse:
    """A parsed ReAct turn.

    Exactly one of :attr:`action` or :attr:`final` is meaningful: either the
    model picked a tool (``action`` + ``action_input``) or it declared it is
    done (``final`` holds the answer).
    """

    __slots__ = ("thought", "action", "action_input", "final")

    def __init__(
        self,
        thought: str,
        action: str | None,
        action_input: str,
        final: str | None,
    ) -> None:
        self.thought = thought
        self.action = action
        self.action_input = action_input
        self.final = final

    @property
    def is_final(self) -> bool:
        """Whether this turn is a terminal answer rather than a tool call."""
        return self.final is not None

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        if self.is_final:
            return f"ReActParse(final={self.final!r})"
        return f"ReActParse(action={self.action!r}, input={self.action_input!r})"


_THOUGHT_RE = re.compile(r"Thought\s*:\s*(.*?)(?=\n\s*(?:Action|Final Answer)\s*:|\Z)", re.DOTALL | re.IGNORECASE)
_ACTION_RE = re.compile(r"Action\s*:\s*(.+?)(?=\n|\Z)", re.IGNORECASE)
_ACTION_INPUT_RE = re.compile(
    r"Action Input\s*:\s*(.*?)(?=\n\s*(?:Observation|Thought)\s*:|\Z)", re.DOTALL | re.IGNORECASE
)
_FINAL_RE = re.compile(r"Final Answer\s*:\s*(.*)\Z", re.DOTALL | re.IGNORECASE)


def parse_react_step(text: str) -> ReActParse:
    """Parse one ``Thought/Action/Action Input`` or ``Final Answer`` turn.

    The parser is lenient: a missing ``Thought`` is tolerated, an ``Action``
    with a fenced or quoted input is unwrapped, and a ``Final Answer`` anywhere
    in the turn ends the loop. When neither an action nor a final answer is
    found, the whole text is returned as the final answer so the loop
    terminates instead of spinning.
    """
    thought_match = _THOUGHT_RE.search(text)
    thought = thought_match.group(1).strip() if thought_match else ""

    final_match = _FINAL_RE.search(text)
    if final_match:
        return ReActParse(thought, None, "", final_match.group(1).strip())

    action_match = _ACTION_RE.search(text)
    if not action_match:
        # No tool and no explicit final marker: treat the reply as the answer.
        return ReActParse(thought, None, "", text.strip())

    action = action_match.group(1).strip().strip("`").strip()
    input_match = _ACTION_INPUT_RE.search(text)
    raw_input = input_match.group(1).strip() if input_match else ""
    action_input = _unwrap_input(raw_input)
    return ReActParse(thought, action, action_input, None)


def _unwrap_input(raw: str) -> str:
    """Strip a surrounding code fence or matched quotes from an action input."""
    fenced = extract_code_block(raw)
    if fenced is not None:
        return fenced
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'"}:
        return raw[1:-1]
    return raw
