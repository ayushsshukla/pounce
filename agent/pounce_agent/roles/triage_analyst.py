"""Triage Analyst: classify and deduplicate sanitizer crashes.

Takes a crash the core produced (sanitizer summary + stack) and (1) collapses
duplicates deterministically by a normalized stack signature — crashes sharing a
top-N frame signature are one bug — and (2) asks the model to categorize the
root cause as a CWE and judge whether it is reachable from real untrusted input.

Categorizing a sanitizer report is a standard testing/debugging question. The
model is never asked whether or how the crash could be exploited; exploitability
judgement belongs to a human (see SCOPE.md).
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field

from pounce_agent.llm.provider import Completer
from pounce_agent.roles.base import Role

__all__ = ["Crash", "CrashClassification", "TriageAnalyst", "stack_signature"]


@dataclass(slots=True)
class Crash:
    """A crash observation handed over by the core."""

    crash_id: str
    sanitizer: str = ""
    stack_frames: list[str] = field(default_factory=list)
    input_summary: str = ""
    harness: str = ""


@dataclass(slots=True)
class CrashClassification:
    """The triage verdict for one crash (never includes exploit content)."""

    crash_id: str
    dedup_key: str
    cwe: str = ""
    bug_type: str = ""
    summary: str = ""
    reachable: bool = False
    confidence: float = 0.0


_HEX = re.compile(r"0x[0-9a-fA-F]+")
_OFFSET = re.compile(r"\+0x[0-9a-fA-F]+|:\d+(?::\d+)?\b|\(\+0x[0-9a-fA-F]+\)")
_FRAME_NUM = re.compile(r"^\s*#\d+\s+")
_WS = re.compile(r"\s+")


def _normalize_frame(frame: str) -> str:
    """Strip volatile parts (addresses, offsets, line numbers) from a frame.

    Two runs of the same bug differ in absolute addresses and ASLR offsets but
    share the symbol path, so normalizing to the stable part is what lets a
    hash collapse them.
    """
    out = _FRAME_NUM.sub("", frame)
    out = _HEX.sub("", out)
    out = _OFFSET.sub("", out)
    out = _WS.sub(" ", out).strip()
    return out


def stack_signature(frames: list[str], *, top_n: int = 5) -> str:
    """Return a deterministic signature over the top ``top_n`` stack frames.

    Frames are normalized (addresses/offsets/line numbers removed) before
    hashing, so the signature is stable across runs of the same bug. Used as the
    dedup key.
    """
    normalized = [_normalize_frame(f) for f in frames[:top_n] if f.strip()]
    joined = "\n".join(normalized)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


_SYSTEM = """You are the Triage Analyst. You are given a sanitizer crash report \
(the sanitizer's own summary and the call stack) from a fuzzing run of an \
open-source C/C++ library. Categorize the underlying software defect.

Return ONLY a JSON object:
  {
    "cwe": "<the most fitting CWE id, e.g. CWE-122, CWE-416, CWE-125, CWE-787>",
    "bug_type": "<short name, e.g. heap-buffer-overflow, use-after-free>",
    "summary": "<2-3 sentences: what the defect is and the likely root cause>",
    "reachable": <true if plausibly reachable from real untrusted input, else false>,
    "confidence": <float 0..1>
  }

Judge only the defect and its reachability from input. Do NOT discuss \
exploitation, severity scoring, or how the crash could be weaponized — that is \
out of scope and decided by a human."""


class TriageAnalyst(Role):
    """Classify crashes (CWE + reachability) and dedup them by stack signature."""

    system_prompt = _SYSTEM

    def __init__(self, llm: Completer) -> None:
        super().__init__(llm)

    def dedup(self, crashes: list[Crash], *, top_n: int = 5) -> dict[str, list[Crash]]:
        """Group ``crashes`` by normalized stack signature.

        Returns a mapping from dedup key to the crashes sharing it; a single
        underlying bug that fired many times collapses to one entry.
        """
        groups: dict[str, list[Crash]] = defaultdict(list)
        for crash in crashes:
            groups[stack_signature(crash.stack_frames, top_n=top_n)].append(crash)
        return dict(groups)

    def classify(self, crash: Crash, *, top_n: int = 5) -> CrashClassification:
        """Classify one crash; the dedup key is computed deterministically."""
        key = stack_signature(crash.stack_frames, top_n=top_n)
        user = self._build_prompt(crash)
        data = self._complete_json_object(user)

        if not data:
            return CrashClassification(crash_id=crash.crash_id, dedup_key=key)

        try:
            confidence = float(data.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        return CrashClassification(
            crash_id=crash.crash_id,
            dedup_key=key,
            cwe=str(data.get("cwe", "")).strip(),
            bug_type=str(data.get("bug_type", "")).strip(),
            summary=str(data.get("summary", "")).strip(),
            reachable=bool(data.get("reachable", False)),
            confidence=max(0.0, min(1.0, confidence)),
        )

    def classify_unique(self, crashes: list[Crash], *, top_n: int = 5) -> list[CrashClassification]:
        """Dedup first, then classify one representative crash per group."""
        groups = self.dedup(crashes, top_n=top_n)
        return [self.classify(group[0], top_n=top_n) for group in groups.values()]

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _build_prompt(crash: Crash) -> str:
        parts: list[str] = []
        if crash.sanitizer:
            parts.append(f"Sanitizer summary:\n{crash.sanitizer}")
        if crash.stack_frames:
            parts.append("Call stack:\n" + "\n".join(crash.stack_frames))
        if crash.input_summary:
            parts.append(f"Crashing input (summary): {crash.input_summary}")
        return "\n\n".join(parts) if parts else "(no crash details provided)"
