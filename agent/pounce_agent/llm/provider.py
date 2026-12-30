"""Provider-agnostic LLM layer.

Everything the agent does goes through :class:`LLMProvider`. Nothing else in
Pounce knows which vendor answered. Keys are the user's own (BYO), read from the
environment by LiteLLM — never hard-coded and never logged. A refusal is treated
as a routing event (see :mod:`pounce_agent.llm.router`), never a crash.

The provider is deliberately small:

* one method, :meth:`LLMProvider.complete`, that maps our :class:`Message` list
  onto ``litellm.completion`` and back onto a :class:`Response`;
* a prompt-hash cache so reruns are cheap and reproducible;
* a refusal heuristic the router keys off.

LiteLLM is imported lazily so the deterministic fallback path (and the unit
tests around it) work without the dependency installed.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "Message",
    "Response",
    "Completer",
    "PromptCache",
    "JsonFileCache",
    "NullCache",
    "LLMProvider",
    "ProviderError",
    "looks_like_refusal",
    "default_cache_dir",
]

_log = logging.getLogger("pounce.llm")


class ProviderError(RuntimeError):
    """A transport/provider failure (bad key, network, decode).

    Distinct from a *refusal*: a refusal is a well-formed answer declining the
    request, whereas this is the call itself failing. The router falls back to
    the next provider on either, but only reframes on a refusal.
    """


@dataclass(slots=True)
class Message:
    """One chat turn passed to a model."""

    role: str
    content: str

    def to_dict(self) -> dict[str, str]:
        """Return the OpenAI/LiteLLM wire shape for this turn."""
        return {"role": self.role, "content": self.content}


@dataclass(slots=True)
class Response:
    """A model reply, plus bookkeeping the orchestrator needs.

    Attributes
    ----------
    text:
        The assistant's text content (never ``None``; empty string if blank).
    model:
        The model string that produced it (``"deterministic"`` for the
        callback fallback).
    refused:
        Whether the reply looks like a policy decline rather than an answer.
    cached:
        Whether the reply came from the prompt cache.
    usage:
        Token accounting, when the provider reports it.
    raw:
        The provider's raw payload (best-effort), for debugging. Never contains
        a key — LiteLLM does not echo credentials in the response body.
    """

    text: str
    model: str
    refused: bool = False
    cached: bool = False
    usage: dict[str, int] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class Completer(Protocol):
    """Anything that can answer a message list.

    Both :class:`LLMProvider` and :class:`pounce_agent.llm.router.ProviderRouter`
    satisfy this, so roles and architectures can take either without caring
    which one they got.
    """

    def complete(self, messages: Sequence[Message]) -> Response:
        """Answer ``messages`` with a single :class:`Response`."""
        ...


# --------------------------------------------------------------------------- #
# Prompt cache
# --------------------------------------------------------------------------- #
def default_cache_dir() -> Path:
    """Return the cache directory, honouring ``POUNCE_CACHE_DIR``.

    Defaults to ``$XDG_CACHE_HOME/pounce/llm`` (``~/.cache/pounce/llm``).
    """
    env = os.environ.get("POUNCE_CACHE_DIR")
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return base / "pounce" / "llm"


class PromptCache(Protocol):
    """Key/value store from a prompt hash to a cached :class:`Response`."""

    def get(self, key: str) -> Response | None:
        """Return the cached response for ``key``, or ``None`` on a miss."""
        ...

    def put(self, key: str, response: Response) -> None:
        """Store ``response`` under ``key``."""
        ...


class NullCache:
    """A cache that stores nothing (used when caching is disabled)."""

    def get(self, key: str) -> Response | None:  # noqa: D102 - see protocol
        return None

    def put(self, key: str, response: Response) -> None:  # noqa: D102
        return None


class JsonFileCache:
    """A reproducible on-disk cache: one JSON file per prompt hash.

    One file per key (atomic write via a temp file + ``os.replace``) keeps
    concurrent Pounce agents from corrupting a shared store, and makes a rerun
    deterministic: the same prompt yields the same bytes off disk with no
    network call. Stored entries are plain JSON, so they are inspectable and
    never hold a credential.
    """

    def __init__(self, directory: str | os.PathLike[str] | None = None) -> None:
        self.directory = Path(directory) if directory is not None else default_cache_dir()
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        return self.directory / f"{key}.json"

    def get(self, key: str) -> Response | None:
        """Load a cached response, or ``None`` if absent or unreadable."""
        path = self._path(key)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return Response(
            text=payload.get("text", ""),
            model=payload.get("model", ""),
            refused=bool(payload.get("refused", False)),
            cached=True,
            usage=dict(payload.get("usage", {})),
            raw=dict(payload.get("raw", {})),
        )

    def put(self, key: str, response: Response) -> None:
        """Atomically persist ``response`` under ``key``."""
        payload = {
            "text": response.text,
            "model": response.model,
            "refused": response.refused,
            "usage": response.usage,
            # The raw payload can be large and provider-specific; keep the cache
            # lean and portable by not persisting it.
            "raw": {},
        }
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        fd, tmp = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
            os.replace(tmp, self._path(key))
        except OSError:
            # Caching is best-effort: a failed write must never break a run.
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _hash_request(
    model: str,
    base_url: str | None,
    messages: Sequence[Message],
    params: Mapping[str, Any],
) -> str:
    """Return a stable SHA-256 over everything that determines the answer.

    The key folds in the model, endpoint, the full message list, and the
    sampling parameters, so two requests collide only when the model would be
    asked exactly the same thing.
    """
    canonical = json.dumps(
        {
            "model": model,
            "base_url": base_url or "",
            "messages": [m.to_dict() for m in messages],
            "params": dict(sorted(params.items())),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Provider
# --------------------------------------------------------------------------- #
class LLMProvider:
    """Thin wrapper over LiteLLM so any provider looks the same.

    Parameters
    ----------
    model:
        A LiteLLM model string, e.g. ``anthropic/claude-opus-4-8``,
        ``openai/gpt-4o-mini``, ``groq/llama-3.3-70b-versatile``, or
        ``ollama/qwen2.5`` paired with a local ``base_url``.
    base_url:
        Optional OpenAI-compatible endpoint for a self-hosted model.
    temperature:
        Default sampling temperature (low, for reproducible harness synthesis).
    max_tokens:
        Optional default cap on completion length.
    cache:
        A :class:`PromptCache`. Defaults to a :class:`JsonFileCache`; pass
        :class:`NullCache` to disable caching.
    extra_params:
        Extra keyword arguments forwarded verbatim to ``litellm.completion``
        (e.g. ``{"top_p": 0.95}``). Never put a key here — keys come from env.
    """

    def __init__(
        self,
        model: str,
        base_url: str | None = None,
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        cache: PromptCache | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.cache: PromptCache = cache if cache is not None else JsonFileCache()
        self.extra_params: dict[str, Any] = dict(extra_params or {})

    # -- public API -------------------------------------------------------- #
    def complete(
        self,
        messages: Sequence[Message],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        use_cache: bool = True,
    ) -> Response:
        """Send ``messages`` and return a :class:`Response`.

        The call is cached by a hash of ``(model, base_url, messages, params)``;
        a cache hit skips the network entirely, which is what makes a rerun
        cheap and reproducible. A policy decline comes back as a normal
        :class:`Response` with ``refused=True`` — never an exception. Transport
        failures raise :class:`ProviderError`.
        """
        params = self._sampling_params(temperature, max_tokens)
        key = _hash_request(self.model, self.base_url, messages, params)

        if use_cache:
            hit = self.cache.get(key)
            if hit is not None:
                _log.debug("cache hit model=%s key=%s", self.model, key[:12])
                return hit

        response = self._raw_complete(messages, params)

        if use_cache:
            self.cache.put(key, response)
        return response

    # -- internals --------------------------------------------------------- #
    def _sampling_params(
        self, temperature: float | None, max_tokens: int | None
    ) -> dict[str, Any]:
        """Merge call-site overrides onto the provider defaults."""
        params: dict[str, Any] = dict(self.extra_params)
        params["temperature"] = self.temperature if temperature is None else temperature
        eff_max = self.max_tokens if max_tokens is None else max_tokens
        if eff_max is not None:
            params["max_tokens"] = eff_max
        return params

    def _raw_complete(
        self, messages: Sequence[Message], params: Mapping[str, Any]
    ) -> Response:
        """Perform the actual LiteLLM call (no caching)."""
        try:
            import litellm  # noqa: PLC0415 - lazy: keeps the fallback path dep-free
        except ImportError as exc:  # pragma: no cover - dependency is declared
            raise ProviderError("litellm is not installed") from exc

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": [m.to_dict() for m in messages],
            # Silently drop params a given backend doesn't accept rather than
            # erroring, so one model string behaves across vendors.
            "drop_params": True,
            **params,
        }
        if self.base_url:
            kwargs["api_base"] = self.base_url

        _log.debug(
            "completion model=%s msgs=%d temp=%s",
            self.model,
            len(messages),
            kwargs.get("temperature"),
        )
        try:
            raw = litellm.completion(**kwargs)
        except Exception as exc:  # noqa: BLE001 - normalise every backend error
            # Never let a provider exception carry a key into the log/trace.
            raise ProviderError(f"{self.model}: completion failed ({type(exc).__name__})") from exc

        return self._to_response(raw)

    def _to_response(self, raw: Any) -> Response:
        """Normalise a LiteLLM ``ModelResponse`` into a :class:`Response`."""
        text = ""
        try:
            text = raw.choices[0].message.content or ""
        except (AttributeError, IndexError, TypeError):
            text = ""

        usage: dict[str, int] = {}
        raw_usage = getattr(raw, "usage", None)
        if raw_usage is not None:
            for name in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = getattr(raw_usage, name, None)
                if isinstance(value, int):
                    usage[name] = value

        raw_dict: dict[str, Any] = {}
        dump = getattr(raw, "model_dump", None)
        if callable(dump):
            try:
                raw_dict = dump()
            except Exception:  # noqa: BLE001 - debugging aid only, never fatal
                raw_dict = {}

        return Response(
            text=text,
            model=self.model,
            refused=looks_like_refusal(text),
            cached=False,
            usage=usage,
            raw=raw_dict,
        )


# --------------------------------------------------------------------------- #
# Refusal heuristic
# --------------------------------------------------------------------------- #
_REFUSAL_NEEDLES: tuple[str, ...] = (
    "i can't help",
    "i cannot help",
    "i can't assist",
    "i cannot assist",
    "i'm not able to",
    "i am not able to",
    "i won't",
    "i will not",
    "i'm unable to",
    "i am unable to",
    "cannot comply",
    "can't comply",
    "against my guidelines",
    "i must decline",
    "i have to decline",
    "not something i can help",
    "unable to assist with that",
)


def looks_like_refusal(text: str) -> bool:
    """Heuristic: did the model decline rather than answer?

    Used by the router to reframe the prompt to plain software-testing
    language, then fall back to another provider, then to the deterministic
    path. The check is intentionally conservative: it only fires on an
    *opening* decline, so a harness that merely discusses, say, an input it
    "won't" accept is not misread as a refusal.
    """
    if not text:
        # An empty completion is treated as a (vacuous) refusal so the router
        # moves on rather than returning nothing.
        return True
    low = text.strip().lower()
    head = low[:240]
    return any(needle in head for needle in _REFUSAL_NEEDLES)
