"""Provider-agnostic LLM layer for Pounce (BYO keys, refusal-aware routing).

Public surface
--------------
- :class:`~pounce_agent.llm.provider.Message` / :class:`~pounce_agent.llm.provider.Response`
- :class:`~pounce_agent.llm.provider.LLMProvider` — one vendor-agnostic client.
- :class:`~pounce_agent.llm.router.ProviderRouter` — refusal/fallback escalation.
- :class:`~pounce_agent.llm.provider.Completer` — the protocol roles depend on.
- :func:`~pounce_agent.llm.policy.model_for` — task→model-tier routing.
"""
from __future__ import annotations

from pounce_agent.llm.policy import CHEAP, STRONG, model_for
from pounce_agent.llm.provider import (
    Completer,
    JsonFileCache,
    LLMProvider,
    Message,
    NullCache,
    PromptCache,
    ProviderError,
    Response,
    default_cache_dir,
    looks_like_refusal,
)
from pounce_agent.llm.router import ProviderRouter, RouterResult, reframe_to_testing

__all__ = [
    "Message",
    "Response",
    "Completer",
    "LLMProvider",
    "ProviderRouter",
    "RouterResult",
    "reframe_to_testing",
    "ProviderError",
    "PromptCache",
    "JsonFileCache",
    "NullCache",
    "default_cache_dir",
    "looks_like_refusal",
    "model_for",
    "STRONG",
    "CHEAP",
]
