"""The agent side of the Pounce bridge.

A thin, synchronous client (:class:`BridgeClient`) over the line-delimited
JSON/stdio protocol the C++ core speaks, plus the pydantic models
(:mod:`pounce_agent.bridge.models`) that mirror the C++ schema one-for-one.

The transport is deliberately dumb (see ``PLAN.md`` §3): the agent proposes a
harness as text, the core compiles and runs it. Everything here is typed so the
roles never build raw JSON.
"""
from __future__ import annotations

from pounce_agent.bridge.client import BridgeClient, BridgeError
from pounce_agent.bridge.models import (
    REPLY_TYPES,
    REQUEST_TYPES,
    AnalyzeSurface,
    BuildResult,
    Coverage,
    Crash,
    Diagnostic,
    Envelope,
    EntryPoint,
    Minimize,
    ProposeHarness,
    ProtocolError,
    RunFuzzer,
    RunResult,
    Surface,
)

__all__ = [
    # client
    "BridgeClient",
    "BridgeError",
    # vocabulary
    "REQUEST_TYPES",
    "REPLY_TYPES",
    # envelope
    "Envelope",
    # request payloads
    "AnalyzeSurface",
    "ProposeHarness",
    "RunFuzzer",
    "Minimize",
    # reply payloads
    "Surface",
    "EntryPoint",
    "BuildResult",
    "Diagnostic",
    "RunResult",
    "Coverage",
    "Crash",
    "ProtocolError",
]
