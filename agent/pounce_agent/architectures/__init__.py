"""Pluggable agentic architectures, all sharing one ``run(goal, tools)`` shape.

- :class:`~pounce_agent.architectures.react.ReActLoop`
  reason/act/observe; default for harness iteration.
- :class:`~pounce_agent.architectures.plan_execute.PlanExecute`
  decompose then execute; breadth over a big target.
- :class:`~pounce_agent.architectures.reflexion.Reflexion`
  remember failures, self-correct across trials.

All implement :class:`~pounce_agent.architectures.base.Architecture`; the
orchestrator picks one per task.
"""
from __future__ import annotations

from pounce_agent.architectures.base import (
    Architecture,
    BaseArchitecture,
    Step,
    Tool,
    Toolset,
    Trace,
    format_tool_catalog,
)
from pounce_agent.architectures.plan_execute import PlanExecute, PlanStep
from pounce_agent.architectures.react import ReActLoop
from pounce_agent.architectures.reflexion import Reflexion

__all__ = [
    "Architecture",
    "BaseArchitecture",
    "Trace",
    "Step",
    "Tool",
    "Toolset",
    "format_tool_catalog",
    "ReActLoop",
    "PlanExecute",
    "PlanStep",
    "Reflexion",
]
