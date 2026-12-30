"""Plan-and-Execute architecture: decompose first, then execute.

Better than a flat ReAct loop for breadth over a large library: the model lays
out an ordered plan of harness/triage steps up front, and the executor then
carries each step out against the toolset. Planning once avoids the per-turn
re-reasoning cost over a wide target, and the plan itself is a useful artifact
(it shows which entry points will be covered and in what order).

Shares the :class:`Architecture` interface, so the orchestrator can swap it in
for ReAct per task.
"""
from __future__ import annotations

from dataclasses import dataclass

from pounce_agent.architectures.base import (
    BaseArchitecture,
    Step,
    Toolset,
    Trace,
    format_tool_catalog,
)
from pounce_agent.llm.parsing import extract_json
from pounce_agent.llm.provider import Completer, Message

__all__ = ["PlanStep", "PlanExecute"]


@dataclass(slots=True)
class PlanStep:
    """One planned action: call ``tool`` with ``argument`` to achieve ``goal``."""

    goal: str
    tool: str
    argument: str


_PLANNER_SYSTEM = """You are a software-testing planner on an authorized \
security-testing project. Given a goal and a set of tools, produce a short, \
ordered plan of concrete testing steps (write a harness, compile it, run the \
fuzzer, minimize a crash, classify it). You never plan exploits — only standard \
testing artifacts.

Return ONLY a JSON array. Each element is an object:
  {{"goal": "<what this step achieves>",
    "tool": "<one tool name>",
    "argument": "<string argument for that tool>"}}

Use only these tools (verbatim names):
{tool_catalog}

Keep the plan minimal and in dependency order. 3-7 steps is typical."""


_REPLAN_SYSTEM = """A testing step failed. Given the original goal, the plan so \
far with observations, and the remaining steps, decide the revised remaining \
plan. Return ONLY a JSON array of the same step objects. Return an empty array \
[] if the goal can no longer be made progress on."""


class PlanExecute(BaseArchitecture):
    """Plan the whole task, then execute each step, with one replan on failure.

    Parameters
    ----------
    llm:
        A :class:`~pounce_agent.llm.provider.Completer`.
    max_steps:
        Cap on executed steps (planning does not count against it).
    allow_replan:
        Whether a failing step triggers a single replan of the remainder.
    """

    name = "plan_execute"

    def __init__(
        self, llm: Completer, *, max_steps: int = 12, allow_replan: bool = True
    ) -> None:
        super().__init__(llm, max_steps=max_steps)
        self.allow_replan = allow_replan

    def run(self, goal: str, tools: Toolset) -> Trace:
        """Plan the task and execute it; return the trace with the plan attached."""
        trace = Trace(goal=goal, architecture=self.name)
        plan = self._plan(goal, tools)
        trace.metadata["plan"] = [vars(step) for step in plan]

        if not plan:
            trace.result = "planner produced no executable steps"
            trace.success = False
            return trace

        executed = 0
        replanned = False
        index = 0
        while index < len(plan) and executed < self.max_steps:
            step = plan[index]
            observation = self.dispatch(tools, step.tool, step.argument)
            trace.add(Step(step.goal, step.tool, step.argument, observation))
            executed += 1

            if _looks_failed(observation) and self.allow_replan and not replanned:
                replanned = True
                remainder = self._replan(goal, trace, plan[index + 1 :], tools)
                trace.metadata["replan"] = [vars(step) for step in remainder]
                plan = plan[: index + 1] + remainder
            index += 1

        trace.result = trace.last_observation
        trace.success = executed > 0 and not _looks_failed(trace.last_observation)
        if executed >= self.max_steps and index < len(plan):
            trace.metadata["stop_reason"] = "max_steps"
        return trace

    # -- planning ---------------------------------------------------------- #
    def _plan(self, goal: str, tools: Toolset) -> list[PlanStep]:
        """Ask the model for an ordered plan and parse it into steps."""
        system = _PLANNER_SYSTEM.format(tool_catalog=format_tool_catalog(tools))
        messages = [Message("system", system), Message("user", f"Goal: {goal}")]
        return self._parse_plan(self._ask(messages), tools)

    def _replan(
        self, goal: str, trace: Trace, remaining: list[PlanStep], tools: Toolset
    ) -> list[PlanStep]:
        """Revise the remaining plan after a failed step."""
        context = (
            f"Original goal: {goal}\n\n"
            f"Progress so far:\n{trace.transcript()}\n\n"
            f"Remaining planned steps: {[vars(s) for s in remaining]}"
        )
        messages = [Message("system", _REPLAN_SYSTEM), Message("user", context)]
        return self._parse_plan(self._ask(messages), tools)

    @staticmethod
    def _parse_plan(text: str, tools: Toolset) -> list[PlanStep]:
        """Parse a JSON plan array, dropping malformed or unknown-tool steps."""
        data = extract_json(text)
        if not isinstance(data, list):
            return []
        steps: list[PlanStep] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            tool = str(item.get("tool", "")).strip()
            if tool not in tools:
                # Skip steps naming a tool we do not have rather than failing.
                continue
            steps.append(
                PlanStep(
                    goal=str(item.get("goal", "")).strip(),
                    tool=tool,
                    argument=str(item.get("argument", "")),
                )
            )
        return steps


def _looks_failed(observation: str) -> bool:
    """Whether an observation reads like a failure the planner should react to."""
    head = observation.strip().lower()[:64]
    return head.startswith("error") or "traceback" in head or "failed" in head
