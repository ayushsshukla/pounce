"""Provider-agnostic LLM layer.

Everything the agent does goes through :class:`LLMProvider`. Nothing else in
Pounce knows which vendor answered. Keys are the user's own (BYO), read from the
environment by LiteLLM. A refusal is treated as a routing event, never a crash.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class Message:
    """One chat turn passed to a model."""
    role: str
    content: str


@dataclass(slots=True)
class Response:
    """A model reply, plus whether the provider refused the request."""
    text: str
    model: str
    refused: bool = False
    raw: dict = field(default_factory=dict)


class LLMProvider:
    """Thin wrapper over LiteLLM so any provider looks the same.

    Parameters
    ----------
    model:
        A LiteLLM model string, e.g. ``anthropic/claude-opus-4-8``,
        ``openai/gpt-4o-mini``, or ``ollama/qwen2.5`` with a local ``base_url``.
    base_url:
        Optional OpenAI-compatible endpoint for a self-hosted model.
    """

    def __init__(self, model: str, base_url: str | None = None) -> None:
        self.model = model
        self.base_url = base_url

    def complete(self, messages: list[Message]) -> Response:
        """Send ``messages`` and return a :class:`Response`.

        Implementation note (WS-D): call ``litellm.completion`` with the key
        from the environment, detect a refusal with :func:`looks_like_refusal`,
        and cache by prompt hash. Left as a stub in the scaffold.
        """
        raise NotImplementedError("WS-D: wire LiteLLM here")


def looks_like_refusal(text: str) -> bool:
    """Heuristic: did the model decline rather than answer?

    Used by the orchestrator to reframe the prompt to plain testing language,
    then fall back to another provider, then to the deterministic path.
    """
    needles = ("i can't help", "i cannot assist", "i'm not able to", "i won't")
    low = text.lower()
    return any(n in low for n in needles)
