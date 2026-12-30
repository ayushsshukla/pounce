"""ReAct architecture: reason -> act -> observe, looped.

The default loop for harness iteration: the model reasons about a compile or
run error, acts (edits the harness), and observes the core's result, until the
harness builds and runs or a step budget is hit. Plan-and-Execute and Reflexion
implement the same ``run`` interface and are chosen per task by the orchestrator.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pounce_agent.llm.provider import LLMProvider, Message


@dataclass(slots=True)
class Step:
    thought: str
    action: str
    observation: str


class ReActLoop:
    """A minimal ReAct controller.

    ``tools`` maps an action name to a callable that returns an observation
    string (e.g. ``compile_harness``, ``run_fuzzer`` on the core via the bridge).
    """

    def __init__(self, llm: LLMProvider, tools: dict[str, Callable[[str], str]],
                 max_steps: int = 12) -> None:
        self.llm = llm
        self.tools = tools
        self.max_steps = max_steps

    def run(self, goal: str) -> list[Step]:
        """Drive the loop toward ``goal``; return the trace of steps.

        WS-E: parse the model's ``Thought/Action/Observation`` output, dispatch
        the action to ``self.tools``, feed the observation back. Stub for now.
        """
        raise NotImplementedError("WS-E: implement the reason/act/observe cycle")
