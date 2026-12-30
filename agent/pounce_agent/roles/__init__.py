"""The Pounce runtime team. Each role is a focused agent with its own prompt.

All prompts ask only standard software-testing questions (write a harness,
classify a crash). None asks the model to find or build an exploit — see
SCOPE.md. That framing is what keeps providers from refusing. Every role shares
the SCOPE banner in :data:`pounce_agent.roles.base.SCOPE_BANNER`.

Roles
-----
:class:`~pounce_agent.roles.surface_scout.SurfaceScout`
    rank untrusted-input entry points; flag what fuzzers miss.
:class:`~pounce_agent.roles.harness_smith.HarnessSmith`
    synthesize a libFuzzer harness for a chosen entry point.
:class:`~pounce_agent.roles.triage_analyst.TriageAnalyst`
    minimize/dedup and classify (CWE) crashes the core produced.
:class:`~pounce_agent.roles.reporter.Reporter`
    draft the coordinated-disclosure advisory (no exploit content).
"""
from __future__ import annotations

from pounce_agent.roles.base import SCOPE_BANNER, Role
from pounce_agent.roles.harness_smith import HarnessArtifact, HarnessSmith
from pounce_agent.roles.reporter import Finding, Reporter
from pounce_agent.roles.surface_scout import EntryPoint, SurfaceScout
from pounce_agent.roles.triage_analyst import (
    Crash,
    CrashClassification,
    TriageAnalyst,
    stack_signature,
)

__all__ = [
    "Role",
    "SCOPE_BANNER",
    "SurfaceScout",
    "EntryPoint",
    "HarnessSmith",
    "HarnessArtifact",
    "TriageAnalyst",
    "Crash",
    "CrashClassification",
    "stack_signature",
    "Reporter",
    "Finding",
]
