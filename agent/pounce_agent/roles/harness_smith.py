"""Harness Smith: write a libFuzzer harness for a chosen entry point.

Given an entry point (typically the Surface Scout's top pick), the Smith asks
the model for a compilable ``LLVMFuzzerTestOneInput`` harness. It is grounded on
the deterministic synthesizer in :mod:`pounce_agent.harness.synth`: the template
is offered to the model as a starting point, and if the model declines or
returns nothing usable, the template itself is returned. So the Smith always
produces a valid harness — the model only ever *improves* the scaffold.

Writing a fuzz harness for a function is a textbook software-testing task, and
the prompt asks for exactly that and nothing more.
"""
from __future__ import annotations

from dataclasses import dataclass

from pounce_agent.harness.synth import FuzzTarget, buffer_target, synth_libfuzzer_harness
from pounce_agent.llm.parsing import extract_code_block
from pounce_agent.llm.provider import Completer
from pounce_agent.roles.base import Role
from pounce_agent.roles.surface_scout import EntryPoint

__all__ = ["HarnessArtifact", "HarnessSmith"]


@dataclass(slots=True)
class HarnessArtifact:
    """A synthesized harness plus provenance.

    Attributes
    ----------
    code:
        The C/C++ harness source, ready to hand to the core for compilation.
    entry_point:
        The name of the function the harness targets.
    source:
        ``"llm"`` if the model produced the code, ``"template"`` if the
        deterministic synthesizer did (refusal/empty/parse fallback).
    notes:
        Any commentary the model gave outside the code block.
    """

    code: str
    entry_point: str
    source: str
    notes: str = ""


_SYSTEM = """You are the Harness Smith. Write a single, self-contained libFuzzer \
harness in C or C++ for the given entry point, so it can be compiled with \
``-fsanitize=fuzzer,address`` and linked against the target library.

Requirements:
- Define exactly ``extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, \
size_t size)``.
- Include the headers needed to declare the target function.
- If the function takes typed arguments, draw them from a ``FuzzedDataProvider`` \
(``#include <fuzzer/FuzzedDataProvider.h>``); keep any pointer/length pair \
consistent.
- Add minimal preconditions/guards so the harness is stable (bail out early on \
degenerate input instead of asserting).
- Do NOT add a ``main``. Do NOT write exploits, payloads, or anything beyond a \
standard fuzz harness.

Output the harness as ONE fenced ```cpp code block. You may add a one or two \
line note before it, but the code block must be complete and compilable."""


class HarnessSmith(Role):
    """Produce a libFuzzer harness for an entry point, grounded on a template."""

    system_prompt = _SYSTEM

    def __init__(self, llm: Completer) -> None:
        super().__init__(llm)

    def template(self, target: FuzzTarget) -> str:
        """Return the deterministic libFuzzer harness for ``target``."""
        return synth_libfuzzer_harness(target)

    def write_harness(
        self,
        entry_point: EntryPoint | str,
        *,
        context: str | None = None,
        fallback_target: FuzzTarget | None = None,
    ) -> HarnessArtifact:
        """Write a harness for ``entry_point``.

        Parameters
        ----------
        entry_point:
            The :class:`EntryPoint` to target, or a bare function name.
        context:
            Optional extra context (surrounding code, type definitions, how the
            input reaches the function) to ground the harness.
        fallback_target:
            A :class:`FuzzTarget` used to synthesize the template that both
            seeds the prompt and backstops a refusal. When omitted, a plain
            ``(const uint8_t*, size_t)`` buffer harness is used.
        """
        point = _as_entry_point(entry_point)
        target = fallback_target or buffer_target(point.name)
        template = synth_libfuzzer_harness(target)

        user = self._build_prompt(point, context, template)
        reply = self._complete(user)
        code = extract_code_block(reply, prefer_lang="cpp") or extract_code_block(reply)

        if code and "LLVMFuzzerTestOneInput" in code:
            notes = _strip_code(reply)
            return HarnessArtifact(code=code, entry_point=point.name, source="llm", notes=notes)

        # Refusal, prose-only reply, or no valid harness: fall back to template.
        return HarnessArtifact(
            code=template,
            entry_point=point.name,
            source="template",
            notes="model did not return a usable harness; used deterministic template",
        )

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _build_prompt(point: EntryPoint, context: str | None, template: str) -> str:
        parts = [f"Entry point: {point.name}"]
        if point.signature:
            parts.append(f"Signature: {point.signature}")
        if point.file:
            parts.append(f"Declared in: {point.file}")
        if point.input_source:
            parts.append(f"Untrusted input source: {point.input_source}")
        if context:
            parts.append(f"\nAdditional context:\n{context}")
        parts.append(
            "\nA deterministic template harness is below. Improve it into a "
            "correct, stable harness for this entry point (better input "
            "modelling, right headers, sensible guards):"
        )
        parts.append(f"```cpp\n{template}```")
        return "\n".join(parts)


def _as_entry_point(entry_point: EntryPoint | str) -> EntryPoint:
    return entry_point if isinstance(entry_point, EntryPoint) else EntryPoint(name=entry_point)


def _strip_code(text: str) -> str:
    """Return the prose around the code block (the model's note), trimmed."""
    idx = text.find("```")
    return text[:idx].strip() if idx > 0 else ""
