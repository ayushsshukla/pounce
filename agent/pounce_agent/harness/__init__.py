"""Harness synthesis: turn a target-function description into harness text.

Pure, LLM-free string builders (see :mod:`pounce_agent.harness.synth`). The
Harness Smith role uses them as its template, and the LLM router's deterministic
fallback uses them when no model will answer — so a valid C/C++ harness scaffold
is always available.
"""
from __future__ import annotations

from pounce_agent.harness.synth import (
    DrawKind,
    FuzzTarget,
    Param,
    buffer_target,
    render_param_draw,
    synth_cbmc_harness,
    synth_libfuzzer_harness,
)

__all__ = [
    "DrawKind",
    "Param",
    "FuzzTarget",
    "buffer_target",
    "synth_libfuzzer_harness",
    "synth_cbmc_harness",
    "render_param_draw",
]
