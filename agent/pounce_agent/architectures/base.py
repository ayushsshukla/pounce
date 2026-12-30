"""Shared contract for Pounce's agentic architectures.

Every architecture — ReAct, Plan-and-Execute, Reflexion — implements one shape::

    run(goal: str, tools: Mapping[str, Tool]) -> Trace

``tools`` maps an action name to a callable that takes a string argument and
returns an observation string. In Pounce those callables are thin wrappers over
the C++ core's bridge (``compile_harness``, ``run_fuzzer``, ``minimize`` …), so
the architectures stay ignorant of transport: they reason, pick a tool by name,
and read back a string. That keeps them swappable per task by the orchestrator.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from pounce_agent.llm.provider import Completer, Message

__all__ = [
    "Tool",
    "Toolset",
    "Step",
    "Trace",
    "Architecture",
    "BaseArchitecture",
    "format_tool_catalog",
]

# A tool: name is the dict key; this is the callable it maps to.
Tool = Callable[[str], str]
Toolset = Mapping[str, Tool]


@dataclass(slots=True)
class Step:
    """One reason/act/observe cycle in a run trace."""

    thought: str
    action: str
    action_input: str
    observation: str


@dataclass(slots=True)
class Trace:
    """The record of an architecture run.

    Attributes
    ----------
    goal:
        The goal the run was given.
    steps:
        The ordered cycles taken.
    result:
        The final answer text (the model's ``Final Answer`` or the last useful
        observation).
    success:
        Whether the run reached a clean terminal state within budget.
    architecture:
        Name of the architecture that produced the trace.
    metadata:
        Free-form extras (plans, reflections, provider events).
    """

    goal: str
    steps: list[Step] = field(default_factory=list)
    result: str = ""
    success: bool = False
    architecture: str = ""
    metadata: dict[str, object] = field(default_factory=dict)

    def add(self, step: Step) -> None:
        """Append ``step`` to the trace."""
        self.steps.append(step)

    @property
    def last_observation(self) -> str:
        """The most recent observation, or empty string if none."""
        return self.steps[-1].observation if self.steps else ""

    def transcript(self) -> str:
        """Render the trace as a readable ``Thought/Action/Observation`` log."""
        lines: list[str] = []
        for i, step in enumerate(self.steps, 1):
            lines.append(f"[{i}] Thought: {step.thought}")
            if step.action:
                lines.append(f"    Action: {step.action}({step.action_input})")
            lines.append(f"    Observation: {step.observation}")
        if self.result:
            lines.append(f"Final: {self.result}")
        return "\n".join(lines)


@runtime_checkable
class Architecture(Protocol):
    """The one interface the orchestrator depends on."""

    def run(self, goal: str, tools: Toolset) -> Trace:
        """Drive ``tools`` toward ``goal`` and return the resulting trace."""
        ...


def format_tool_catalog(tools: Toolset) -> str:
    """Render a tool catalog for a system prompt.

    The docstring of each tool callable (first line) becomes its description, so
    tool authors document the tool once, at the callable, and it shows up here.
    """
    if not tools:
        return "(no tools available)"
    lines: list[str] = []
    for name, fn in tools.items():
        doc = (fn.__doc__ or "").strip().splitlines()
        desc = doc[0].strip() if doc else "no description"
        lines.append(f"- {name}: {desc}")
    return "\n".join(lines)


class BaseArchitecture:
    """Common machinery for the concrete architectures.

    Holds the :class:`~pounce_agent.llm.provider.Completer` and a step budget,
    and offers helpers for calling the model and dispatching a tool safely.
    """

    name: str = "base"

    def __init__(self, llm: Completer, *, max_steps: int = 12) -> None:
        self.llm = llm
        self.max_steps = max_steps

    def _ask(self, messages: Sequence[Message]) -> str:
        """Call the model and return its text (refusals surface as text)."""
        return self.llm.complete(messages).text

    @staticmethod
    def dispatch(tools: Toolset, action: str, action_input: str) -> str:
        """Invoke ``tools[action]`` with ``action_input``, never raising out.

        An unknown action or a tool that throws becomes an observation string,
        so the loop can show the model what went wrong and let it recover
        instead of crashing the run.
        """
        fn = tools.get(action)
        if fn is None:
            available = ", ".join(tools) or "(none)"
            return f"ERROR: unknown action '{action}'. Available tools: {available}."
        try:
            return fn(action_input)
        except Exception as exc:  # noqa: BLE001 - tool errors are observations
            return f"ERROR: tool '{action}' raised {type(exc).__name__}: {exc}"
