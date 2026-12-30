"""Reflexion architecture: remember failures, self-correct across trials.

Wraps an inner architecture (ReAct by default) and gives it a memory. When a
trial fails — a harness that won't build, a run that reaches nothing — the model
is asked to reflect, in writing, on *why* it failed and what to do differently.
That reflection is carried into the next trial's goal, so the agent does not
repeat the same dead end. This matches Pounce's phase-4 need: harnesses that
degrade coverage should be remembered and avoided, not re-proposed.

Shares the :class:`Architecture` interface. The inner architecture is injected,
so Reflexion can sit over ReAct or Plan-and-Execute alike.
"""
from __future__ import annotations

from collections.abc import Callable

from pounce_agent.architectures.base import (
    Architecture,
    BaseArchitecture,
    Step,
    Toolset,
    Trace,
)
from pounce_agent.architectures.react import ReActLoop
from pounce_agent.llm.provider import Completer, Message

__all__ = ["Reflexion", "SuccessCheck"]

# Decides whether a trial's trace counts as success. Defaults to ``trace.success``.
SuccessCheck = Callable[[Trace], bool]


_REFLECT_SYSTEM = """You are reviewing a failed software-testing attempt on an \
authorized security-testing project. Read the goal and the transcript of what \
was tried, and write a brief, concrete reflection (2-4 sentences) on why it \
failed and what to do differently next time. Be specific about the tool, the \
error, and the fix. Do not restate the whole transcript. Output only the \
reflection text."""


def _default_success(trace: Trace) -> bool:
    return trace.success


class Reflexion(BaseArchitecture):
    """Retry an inner architecture across trials, accumulating reflections.

    Parameters
    ----------
    llm:
        The :class:`~pounce_agent.llm.provider.Completer` used for reflection
        (and for the default inner ReAct loop, if none is supplied).
    inner:
        The architecture run each trial. Defaults to a fresh :class:`ReActLoop`.
    max_trials:
        How many times to attempt the goal before giving up.
    success_check:
        Predicate deciding whether a trial succeeded. Defaults to
        ``trace.success``.
    max_steps:
        Step budget forwarded to the default inner loop (ignored if ``inner``
        is supplied explicitly).
    """

    name = "reflexion"

    def __init__(
        self,
        llm: Completer,
        *,
        inner: Architecture | None = None,
        max_trials: int = 3,
        success_check: SuccessCheck | None = None,
        max_steps: int = 12,
    ) -> None:
        super().__init__(llm, max_steps=max_steps)
        self.inner: Architecture = inner if inner is not None else ReActLoop(llm, max_steps=max_steps)
        self.max_trials = max_trials
        self.success_check = success_check or _default_success

    def run(self, goal: str, tools: Toolset) -> Trace:
        """Attempt ``goal`` up to ``max_trials`` times, reflecting between tries.

        Returns the first succeeding trial's trace, or the last trial's trace if
        none succeed. Every trial and reflection is recorded in the returned
        trace's metadata for observability.
        """
        memory: list[str] = []
        trials: list[dict[str, object]] = []
        last: Trace | None = None

        for attempt in range(1, self.max_trials + 1):
            augmented = self._augment(goal, memory)
            trial = self.inner.run(augmented, tools)
            last = trial
            succeeded = self.success_check(trial)
            trials.append(
                {
                    "attempt": attempt,
                    "success": succeeded,
                    "steps": len(trial.steps),
                    "result": trial.result,
                }
            )

            if succeeded:
                return self._finish(goal, trial, memory, trials, success=True)

            if attempt < self.max_trials:
                memory.append(self._reflect(goal, trial))

        # No trial succeeded: return the last attempt, annotated.
        assert last is not None  # noqa: S101 - loop runs at least once
        return self._finish(goal, last, memory, trials, success=False)

    # -- internals --------------------------------------------------------- #
    def _augment(self, goal: str, memory: list[str]) -> str:
        """Prepend accumulated reflections to the goal for the next trial."""
        if not memory:
            return goal
        lessons = "\n".join(f"- {note}" for note in memory)
        return (
            f"{goal}\n\n"
            f"Lessons from previous failed attempts (do not repeat these mistakes):\n"
            f"{lessons}"
        )

    def _reflect(self, goal: str, trial: Trace) -> str:
        """Ask the model to reflect on a failed trial; return the lesson text."""
        context = f"Goal: {goal}\n\nTranscript of the failed attempt:\n{trial.transcript()}"
        messages = [Message("system", _REFLECT_SYSTEM), Message("user", context)]
        reflection = self._ask(messages).strip()
        return reflection or "Previous attempt failed; vary the approach and recheck tool errors."

    def _finish(
        self,
        goal: str,
        trace: Trace,
        memory: list[str],
        trials: list[dict[str, object]],
        *,
        success: bool,
    ) -> Trace:
        """Attach Reflexion bookkeeping to the chosen trial trace and return it."""
        out = Trace(
            goal=goal,
            steps=list(trace.steps),
            result=trace.result,
            success=success,
            architecture=self.name,
        )
        out.metadata.update(trace.metadata)
        out.metadata["reflexion_trials"] = trials
        out.metadata["reflexion_memory"] = list(memory)
        out.metadata["inner_architecture"] = getattr(self.inner, "name", type(self.inner).__name__)
        if not success and not out.steps:
            out.add(Step("no successful trial", "", "", "(reflexion exhausted)"))
        return out
