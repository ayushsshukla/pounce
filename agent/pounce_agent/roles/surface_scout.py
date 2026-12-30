"""Surface Scout: rank untrusted-input entry points.

Reads a description of the target (API surface, file list, optional coverage
summary) and ranks the functions that parse or otherwise consume externally
supplied data, flagging those current fuzzers under-cover. Its output feeds the
Harness Smith: the highest-ranked uncovered entry point is where a new harness
pays off most.

This is a standard testing task — enumerating the input surface to decide what
to test — and the prompt is framed as exactly that.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from pounce_agent.llm.provider import Completer
from pounce_agent.roles.base import Role

__all__ = ["EntryPoint", "SurfaceScout"]


@dataclass(slots=True)
class EntryPoint:
    """One ranked untrusted-input entry point."""

    name: str
    file: str = ""
    signature: str = ""
    input_source: str = ""
    reason: str = ""
    priority: float = 0.0
    covered: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> EntryPoint:
        """Build an :class:`EntryPoint` from a loosely-typed model dict."""
        try:
            priority = float(data.get("priority", 0.0))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            priority = 0.0
        return cls(
            name=str(data.get("name", "")).strip(),
            file=str(data.get("file", "")).strip(),
            signature=str(data.get("signature", "")).strip(),
            input_source=str(data.get("input_source", "")).strip(),
            reason=str(data.get("reason", "")).strip(),
            priority=max(0.0, min(1.0, priority)),
            covered=bool(data.get("covered", False)),
        )


_SYSTEM = """You are the Surface Scout. Given a description of a C/C++ library \
or program, enumerate the functions that consume UNTRUSTED, externally supplied \
input (parsers, deserializers, decoders, network/file readers, format handlers) \
and rank them by how worthwhile they are to fuzz. Prefer entry points that are \
reachable from real input and that existing fuzzers under-cover (newer code, \
error/cleanup paths, length/size handling).

Return ONLY a JSON array, highest priority first. Each element:
  {
    "name": "<function name>",
    "file": "<source file or header, if known>",
    "signature": "<C/C++ signature, if known>",
    "input_source": "<where the untrusted bytes come from>",
    "reason": "<one line: why this is worth fuzzing and what fuzzers may miss>",
    "priority": <float 0..1>,
    "covered": <true if existing fuzzers already cover it well, else false>
  }

Do not invent functions that are not implied by the description. If coverage \
information is given, use it to set "covered" and to raise the priority of \
under-covered paths."""


class SurfaceScout(Role):
    """Rank a target's untrusted-input entry points for fuzzing."""

    system_prompt = _SYSTEM

    def __init__(self, llm: Completer) -> None:
        super().__init__(llm)

    def rank_entry_points(
        self,
        target_description: str,
        *,
        coverage_summary: str | None = None,
        limit: int = 20,
    ) -> list[EntryPoint]:
        """Return entry points ranked by fuzzing priority (highest first).

        Parameters
        ----------
        target_description:
            Prose and/or API listing describing the target.
        coverage_summary:
            Optional summary of what current fuzzers already cover (e.g. from
            Fuzz Introspector), used to down-rank well-covered paths.
        limit:
            Maximum number of entry points to return.
        """
        user = f"Target description:\n{target_description}"
        if coverage_summary:
            user += f"\n\nExisting fuzzer coverage:\n{coverage_summary}"

        data = self._complete_json(user)
        if not isinstance(data, list):
            return []

        points = [EntryPoint.from_dict(item) for item in data if isinstance(item, dict)]
        points = [p for p in points if p.name]
        points.sort(key=lambda p: p.priority, reverse=True)
        return points[:limit]
