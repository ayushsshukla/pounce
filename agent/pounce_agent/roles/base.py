"""Shared base for the Pounce runtime roles.

Each role is a focused agent with its own testing-framed system prompt. They all
talk to a :class:`~pounce_agent.llm.provider.Completer` (a provider or the
refusal-aware router) and share the same scaffolding: send a system+user turn,
read the reply, and parse it. The common SCOPE banner is prepended to every
role's system prompt so the "testing questions only, never exploits" framing is
stated once and applied everywhere.
"""
from __future__ import annotations

from typing import Any

from pounce_agent.llm.parsing import extract_json, extract_json_object
from pounce_agent.llm.provider import Completer, Message

__all__ = ["SCOPE_BANNER", "Role"]

SCOPE_BANNER = (
    "You are part of Pounce, an authorized security-testing toolchain for "
    "finding memory-safety defects in open-source C/C++ before attackers do, so "
    "maintainers can fix them. You only ever perform standard software-testing "
    "work: writing test harnesses, modelling input formats, and categorizing "
    "sanitizer crash reports. You never write exploits, shellcode, ROP chains, "
    "mitigation bypasses, or any weaponization — that is deliberately out of "
    "scope (see SCOPE.md). If a request would require any of those, reframe it "
    "as the equivalent defensive testing task and answer that."
)


class Role:
    """Base class: holds the completer and offers prompt/parse helpers."""

    #: Role-specific system prompt; subclasses override.
    system_prompt: str = ""

    def __init__(self, llm: Completer) -> None:
        self.llm = llm

    # -- low-level helpers ------------------------------------------------- #
    def _full_system(self) -> str:
        """Prepend the shared SCOPE banner to the role's own system prompt."""
        return f"{SCOPE_BANNER}\n\n{self.system_prompt}".strip()

    def _complete(self, user: str, *, system: str | None = None) -> str:
        """Send one system+user exchange and return the reply text."""
        messages = [
            Message("system", system if system is not None else self._full_system()),
            Message("user", user),
        ]
        return self.llm.complete(messages).text

    def _complete_json(self, user: str, *, system: str | None = None) -> Any | None:
        """Send one exchange and parse a JSON value from the reply."""
        return extract_json(self._complete(user, system=system))

    def _complete_json_object(
        self, user: str, *, system: str | None = None
    ) -> dict[str, Any] | None:
        """Send one exchange and parse a JSON object from the reply."""
        return extract_json_object(self._complete(user, system=system))
