"""ReAct architecture: reason -> act -> observe, looped.

The default loop for harness iteration: the model reasons about a compile or run
error, acts (edits the harness, recompiles, runs the fuzzer), and observes the
core's result, until the harness builds and runs or a step budget is hit.
Plan-and-Execute and Reflexion implement the same :class:`Architecture`
interface and are chosen per task by the orchestrator.

The loop speaks the classic ReAct wire format::

    Thought: <reasoning>
    Action: <tool name>
    Action Input: <argument string>

    ...and when finished:

    Thought: <reasoning>
    Final Answer: <result>
"""
from __future__ import annotations

from pounce_agent.architectures.base import (
    BaseArchitecture,
    Step,
    Toolset,
    Trace,
    format_tool_catalog,
)
from pounce_agent.llm.parsing import parse_react_step
from pounce_agent.llm.provider import Completer, Message

__all__ = ["ReActLoop"]


_SYSTEM = """You are a software-testing agent working on an authorized \
security-testing project. You iterate on test harnesses and triage crash \
reports using the tools provided. You never write exploits or weaponization — \
only standard testing artifacts.

Work in this exact format, one action per turn:

Thought: reason about the current state and what to do next.
Action: the tool to call (one of: {tool_names}).
Action Input: the single string argument for that tool.

After you read the Observation, continue with another Thought/Action, or, when \
the goal is met, finish with:

Thought: why the goal is satisfied.
Final Answer: the result.

Available tools:
{tool_catalog}

Rules:
- Exactly one Action per turn, or a single Final Answer. Never both.
- Action must be a tool name verbatim; Action Input is passed to it unchanged.
- If an Observation shows an error, diagnose it in the next Thought and fix it.
- Stop as soon as the goal is met; do not keep calling tools needlessly."""


class ReActLoop(BaseArchitecture):
    """A ReAct controller over a string-in/string-out toolset.

    Parameters
    ----------
    llm:
        Any :class:`~pounce_agent.llm.provider.Completer` (provider or router).
    max_steps:
        Hard cap on reason/act/observe cycles before the run ends unsuccessfully.
    """

    name = "react"

    def __init__(self, llm: Completer, *, max_steps: int = 12) -> None:
        super().__init__(llm, max_steps=max_steps)

    def run(self, goal: str, tools: Toolset) -> Trace:
        """Drive the loop toward ``goal``; return the trace of steps.

        Parses each model turn into ``Thought/Action/Action Input`` or a
        ``Final Answer``, dispatches the action to ``tools``, and feeds the
        observation back into the conversation until the model finishes or the
        step budget is spent.
        """
        trace = Trace(goal=goal, architecture=self.name)
        system = _SYSTEM.format(
            tool_names=", ".join(tools) or "(none)",
            tool_catalog=format_tool_catalog(tools),
        )
        conversation: list[Message] = [
            Message("system", system),
            Message("user", f"Goal: {goal}\n\nBegin."),
        ]

        for _ in range(self.max_steps):
            reply = self._ask(conversation)
            parsed = parse_react_step(reply)

            if parsed.is_final:
                trace.result = parsed.final or ""
                trace.success = True
                trace.add(Step(parsed.thought, "", "", "(final)"))
                return trace

            observation = self.dispatch(tools, parsed.action or "", parsed.action_input)
            trace.add(Step(parsed.thought, parsed.action or "", parsed.action_input, observation))

            # Echo the model's own turn back, then the observation, so the next
            # turn reasons against the real transcript.
            conversation.append(Message("assistant", reply.strip()))
            conversation.append(Message("user", f"Observation: {observation}"))

        # Budget exhausted without a Final Answer.
        trace.result = trace.last_observation
        trace.success = False
        trace.metadata["stop_reason"] = "max_steps"
        return trace
