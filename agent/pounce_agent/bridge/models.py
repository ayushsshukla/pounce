"""Typed pydantic models mirroring the C++ bridge schema.

These are the Python counterparts of the structs in
``core/include/pounce/bridge/protocol.hpp``. Field names match the JSON wire
format one-for-one so the two sides never drift. The one subtlety is
:class:`Crash.input`: it is raw bytes in memory but travels as a base64 string
under the key ``input_b64`` (JSON has no byte type), handled transparently here.

See ``core/include/pounce/bridge/codec.hpp`` for the matching C++ serializers.
"""
from __future__ import annotations

import base64

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
)

# --- Message vocabulary -----------------------------------------------------

#: Request ``type`` discriminators (agent -> core).
REQUEST_TYPES = frozenset(
    {"analyze_surface", "propose_harness", "run_fuzzer", "minimize"}
)
#: Reply ``type`` discriminators (core -> agent).
REPLY_TYPES = frozenset(
    {"surface", "build_result", "run_result", "crash", "error"}
)


class _Model(BaseModel):
    """Base: forbid unknown fields on our side, allow alias population."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")


# --- Envelope ---------------------------------------------------------------


class Envelope(_Model):
    """The wire frame ``{id, type, payload}``, one JSON object per line."""

    id: int = 0
    type: str
    payload: dict = Field(default_factory=dict)


# --- Request payloads (agent -> core) ---------------------------------------


class AnalyzeSurface(_Model):
    """Payload for an ``analyze_surface`` request."""

    target: str


class ProposeHarness(_Model):
    """Payload for a ``propose_harness`` request."""

    source: str
    name: str = ""
    entry_point: str = ""


class RunFuzzer(_Model):
    """Payload for a ``run_fuzzer`` request."""

    harness: str
    budget_seconds: int
    max_execs: int = 0


# --- Shared / reply payloads (core -> agent) --------------------------------


class EntryPoint(_Model):
    """One ranked attack-surface entry point."""

    symbol: str
    file: str = ""
    line: int = 0
    score: float = 0.0
    reason: str = ""
    covered: bool = False


class Surface(_Model):
    """Payload of a ``surface`` reply: ranked entry points, best first."""

    entry_points: list[EntryPoint] = Field(default_factory=list)


class Diagnostic(_Model):
    """One compiler diagnostic, for the ReAct loop to read and fix."""

    severity: str = ""
    file: str = ""
    line: int = 0
    column: int = 0
    message: str = ""


class BuildResult(_Model):
    """Payload of a ``build_result`` reply: built, or diagnostics to fix."""

    ok: bool
    harness: str = ""
    artifact: str = ""
    diagnostics: list[Diagnostic] = Field(default_factory=list)


class Coverage(_Model):
    """Coverage reached by a fuzzing run."""

    edges: int = 0
    features: int = 0
    corpus_size: int = 0


class RunResult(_Model):
    """Payload of a ``run_result`` reply: progress and the stall flag."""

    coverage: Coverage = Field(default_factory=Coverage)
    stalled: bool
    executions: int = 0
    stall_reason: str = ""


class Crash(_Model):
    """A proof-of-vulnerability. No exploit content ever lives here (SCOPE.md)."""

    harness: str = ""
    #: Raw crashing bytes in memory; (de)serialized as base64 under ``input_b64``.
    input: bytes = Field(default=b"", alias="input_b64")
    sanitizer: str = ""
    trace: str = ""
    cwe: str = ""

    @field_validator("input", mode="before")
    @classmethod
    def _decode_input(cls, value: object) -> object:
        """Accept a base64 string from the wire, or bytes constructed locally."""
        if isinstance(value, str):
            return base64.b64decode(value)
        return value

    @field_serializer("input")
    def _encode_input(self, value: bytes) -> str:
        """Emit bytes as a base64 string under the ``input_b64`` alias."""
        return base64.b64encode(value).decode("ascii")


class Minimize(_Model):
    """Payload for a ``minimize`` request: the crash whose input to shrink."""

    crash: Crash


class ProtocolError(_Model):
    """Payload of an ``error`` reply: an out-of-band transport failure."""

    code: str = ""
    message: str = ""
