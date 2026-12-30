"""Deterministic synthesis of C/C++ fuzz harnesses.

These helpers turn a *description* of a target function — its name, headers, and
parameters — into a compilable libFuzzer harness (``LLVMFuzzerTestOneInput``) as
text, ready to hand to the C++ core over the bridge. They are pure string
builders with no LLM in the loop, which is exactly why the Harness Smith uses
them as its template and the router's deterministic fallback can lean on them
when no model will answer: the scaffold is always available and always valid
C++.

Two input shapes are supported:

* **buffer targets** — the function already takes ``(const uint8_t*, size_t)``;
  the harness forwards libFuzzer's buffer directly.
* **structured targets** — the function takes typed arguments; each is drawn
  from a ``FuzzedDataProvider`` so libFuzzer can explore the argument space.

A matching CBMC harness scaffold is also produced, for the symbolic side of the
fuzzer↔symbolic handoff (see ``PLAN.md`` §3.3).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

__all__ = [
    "DrawKind",
    "Param",
    "FuzzTarget",
    "buffer_target",
    "synth_libfuzzer_harness",
    "synth_cbmc_harness",
    "render_param_draw",
]


class DrawKind(str, Enum):
    """How a parameter's value is drawn from fuzzer-supplied bytes."""

    INT = "int"
    """A signed/unsigned integral, via ``ConsumeIntegral<T>()``."""
    BOOL = "bool"
    """A boolean, via ``ConsumeBool()``."""
    FLOAT = "float"
    """A floating-point value, via ``ConsumeFloatingPoint<T>()``."""
    STRING = "string"
    """A ``std::string``, via ``ConsumeRandomLengthString()``."""
    CSTRING = "cstring"
    """A NUL-terminated ``const char*`` backed by a drawn ``std::string``."""
    BYTES = "bytes"
    """A ``std::vector<uint8_t>`` of bounded length; the arg is its ``.data()``."""
    REMAINING = "remaining"
    """All remaining bytes as a ``std::vector<uint8_t>``; the arg is its ``.data()``."""
    ENUM = "enum"
    """An enum value, via ``ConsumeEnum`` emulation over a fixed count."""


@dataclass(slots=True)
class Param:
    """One parameter of the target function.

    Attributes
    ----------
    name:
        Local variable name used in the harness.
    c_type:
        The C/C++ type the function expects (e.g. ``int``, ``const char*``,
        ``std::size_t``). Used verbatim at the call site.
    kind:
        How to draw the value from the :class:`FuzzedDataProvider`.
    draw_type:
        For :attr:`DrawKind.INT`/:attr:`DrawKind.FLOAT`, the concrete numeric
        type passed to the templated ``Consume*`` call (defaults to ``c_type``).
    length_of:
        When this parameter is the length companion of a ``bytes``/``remaining``
        parameter, the name of that parameter. No value is drawn; the call-site
        argument becomes ``<length_of>.size()``, keeping pointer and length
        consistent.
    max_len:
        Upper bound on a ``bytes`` draw (ignored for other kinds).
    enum_count:
        Number of enumerators, for :attr:`DrawKind.ENUM`.
    """

    name: str
    c_type: str
    kind: DrawKind = DrawKind.INT
    draw_type: str | None = None
    length_of: str | None = None
    max_len: int = 4096
    enum_count: int = 0


@dataclass(slots=True)
class FuzzTarget:
    """A description of the function to fuzz.

    Attributes
    ----------
    function:
        The function's name (optionally already namespace-qualified).
    headers:
        ``#include`` targets needed to declare the function (angle-bracket names
        like ``openssl/ssl.h`` or quoted local paths).
    params:
        The ordered parameters. Empty + :attr:`consumes_buffer` ``True`` yields
        a straight buffer-forwarding harness.
    return_type:
        The function's return type (only used in comments/CBMC assumptions).
    namespace:
        Optional namespace to qualify the call (``"ns::"`` or ``"ns"``).
    preconditions:
        Extra C++ statements injected before the call (guards, setup, early
        ``return 0`` on invalid draws).
    consumes_buffer:
        If ``True``, the harness forwards ``(data, size)`` straight to the
        function and ``params`` is ignored.
    setup / teardown:
        Optional statements emitted once around the call (e.g. library init).
    """

    function: str
    headers: list[str] = field(default_factory=list)
    params: list[Param] = field(default_factory=list)
    return_type: str = "void"
    namespace: str = ""
    preconditions: list[str] = field(default_factory=list)
    consumes_buffer: bool = False
    setup: list[str] = field(default_factory=list)
    teardown: list[str] = field(default_factory=list)

    def qualified_call(self) -> str:
        """Return the function name with its namespace prefix, if any."""
        if not self.namespace:
            return self.function
        prefix = self.namespace if self.namespace.endswith("::") else f"{self.namespace}::"
        return f"{prefix}{self.function}"


def buffer_target(function: str, headers: list[str] | None = None) -> FuzzTarget:
    """Convenience constructor for a classic ``(const uint8_t*, size_t)`` target."""
    return FuzzTarget(
        function=function,
        headers=list(headers or []),
        consumes_buffer=True,
        return_type="int",
    )


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def _render_includes(headers: list[str], *, need_fdp: bool) -> str:
    """Render the include block, de-duplicated and ordered for readability."""
    std = ["<cstddef>", "<cstdint>"]
    if need_fdp:
        std.append("<fuzzer/FuzzedDataProvider.h>")
    lines = [f"#include {h}" for h in std]
    seen: set[str] = set(std)
    for header in headers:
        inc = header if header.startswith(("<", '"')) else f"<{header}>"
        if inc not in seen:
            seen.add(inc)
            lines.append(f"#include {inc}")
    return "\n".join(lines)


def render_param_draw(param: Param) -> tuple[list[str], str]:
    """Render one parameter.

    Returns a ``(statements, call_argument)`` pair: the C++ statements that draw
    the value into locals, and the expression to pass at the call site.
    """
    if param.length_of is not None:
        # A length companion: no draw, derive the count from the buffer param.
        return [], f"static_cast<{param.c_type}>({param.length_of}.size())"

    name = param.name
    draw_type = param.draw_type or param.c_type

    if param.kind is DrawKind.INT:
        return [f"{param.c_type} {name} = fdp.ConsumeIntegral<{draw_type}>();"], name
    if param.kind is DrawKind.BOOL:
        return [f"{param.c_type} {name} = fdp.ConsumeBool();"], name
    if param.kind is DrawKind.FLOAT:
        return [f"{param.c_type} {name} = fdp.ConsumeFloatingPoint<{draw_type}>();"], name
    if param.kind is DrawKind.STRING:
        return [f"std::string {name} = fdp.ConsumeRandomLengthString();"], name
    if param.kind is DrawKind.CSTRING:
        return (
            [f"std::string {name}_s = fdp.ConsumeRandomLengthString();"],
            f"{name}_s.c_str()",
        )
    if param.kind is DrawKind.BYTES:
        stmts = [
            f"std::vector<uint8_t> {name} = "
            f"fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, {param.max_len}));",
        ]
        return stmts, f"{name}.data()"
    if param.kind is DrawKind.REMAINING:
        return (
            [f"std::vector<uint8_t> {name} = fdp.ConsumeRemainingBytes<uint8_t>();"],
            f"{name}.data()",
        )
    if param.kind is DrawKind.ENUM:
        count = max(param.enum_count, 1)
        return (
            [
                f"{param.c_type} {name} = static_cast<{param.c_type}>("
                f"fdp.ConsumeIntegralInRange<int>(0, {count - 1}));",
            ],
            name,
        )
    raise ValueError(f"unhandled draw kind: {param.kind}")  # pragma: no cover


def _needs_vector(params: list[Param]) -> bool:
    return any(p.kind in {DrawKind.BYTES, DrawKind.REMAINING} for p in params)


def _needs_string(params: list[Param]) -> bool:
    return any(p.kind in {DrawKind.STRING, DrawKind.CSTRING} for p in params)


def _indent(lines: list[str], spaces: int = 2) -> list[str]:
    pad = " " * spaces
    return [f"{pad}{line}" if line else line for line in lines]


def synth_libfuzzer_harness(target: FuzzTarget) -> str:
    """Build a complete libFuzzer harness for ``target`` as a C++ source string.

    The result defines ``LLVMFuzzerTestOneInput`` and compiles against the
    target's headers. For a buffer target the fuzzer buffer is forwarded
    directly; otherwise every argument is drawn from a ``FuzzedDataProvider``.
    """
    if target.consumes_buffer or not target.params:
        return _synth_buffer_harness(target)
    return _synth_structured_harness(target)


def _synth_buffer_harness(target: FuzzTarget) -> str:
    """Harness for a function that already takes ``(const uint8_t*, size_t)``."""
    includes = _render_includes(target.headers, need_fdp=False)
    body: list[str] = []
    body.extend(target.setup)
    body.extend(target.preconditions)
    body.append(f"{target.qualified_call()}(data, size);")
    body.extend(target.teardown)
    body.append("return 0;")

    return (
        f"// Auto-generated libFuzzer harness for {target.qualified_call()}.\n"
        f"// Forwards the fuzzer buffer straight to a (const uint8_t*, size_t) entry point.\n"
        f"{includes}\n\n"
        f"extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n"
        f"{chr(10).join(_indent(body))}\n"
        f"}}\n"
    )


def _synth_structured_harness(target: FuzzTarget) -> str:
    """Harness that draws each typed argument from a FuzzedDataProvider."""
    extra_headers = list(target.headers)
    if _needs_vector(target.params) and "<vector>" not in extra_headers:
        extra_headers.insert(0, "<vector>")
    if _needs_string(target.params) and "<string>" not in extra_headers:
        extra_headers.insert(0, "<string>")
    includes = _render_includes(extra_headers, need_fdp=True)

    draws: list[str] = []
    args: list[str] = []
    for param in target.params:
        statements, arg = render_param_draw(param)
        draws.extend(statements)
        args.append(arg)

    body: list[str] = ["FuzzedDataProvider fdp(data, size);"]
    body.extend(target.setup)
    body.extend(draws)
    body.extend(target.preconditions)
    body.append(f"{target.qualified_call()}({', '.join(args)});")
    body.extend(target.teardown)
    body.append("return 0;")

    return (
        f"// Auto-generated libFuzzer harness for {target.qualified_call()}.\n"
        f"// Draws typed arguments from the fuzzer buffer via FuzzedDataProvider.\n"
        f"{includes}\n\n"
        f"extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n"
        f"{chr(10).join(_indent(body))}\n"
        f"}}\n"
    )


def synth_cbmc_harness(target: FuzzTarget, *, unwind: int = 8) -> str:
    """Build a CBMC proof harness scaffold for ``target``.

    The scaffold declares non-deterministic inputs (``nondet_*``), constrains
    them with ``__CPROVER_assume`` from the target's preconditions, and calls the
    function — the shape the symbolic side needs when the fuzzer hands off a
    stuck branch. ``unwind`` is recorded as the suggested loop bound for the
    ``cbmc`` invocation.
    """
    includes = _render_includes(target.headers, need_fdp=False)
    lines: list[str] = [f"// Suggested: cbmc --unwind {unwind} --bounds-check --pointer-check"]
    decls: list[str] = []
    args: list[str] = []

    if target.consumes_buffer or not target.params:
        decls.append("size_t size = nondet_size();")
        decls.append(f"__CPROVER_assume(size <= {max(1, unwind)});")
        decls.append("uint8_t *data = malloc(size);")
        decls.append("__CPROVER_assume(data != NULL);")
        args = ["data", "size"]
    else:
        for param in target.params:
            decls.append(f"{param.c_type} {param.name} = nondet_{_sanitize(param.name)}();")
            if param.length_of is not None:
                # Keep a length companion bounded so the proof terminates.
                decls.append(f"__CPROVER_assume({param.name} <= {max(1, unwind)});")
            args.append(param.name)

    assumes = [f"__CPROVER_assume({cond});" for cond in target.preconditions]
    body = decls + assumes + [f"{target.qualified_call()}({', '.join(args)});"]

    return (
        f"// Auto-generated CBMC proof harness for {target.qualified_call()}.\n"
        f"{includes}\n"
        f"#include <stdlib.h>\n\n"
        f"{chr(10).join(lines)}\n"
        f"void harness(void) {{\n"
        f"{chr(10).join(_indent(body))}\n"
        f"}}\n"
    )


def _sanitize(name: str) -> str:
    """Make ``name`` safe as part of a C identifier."""
    return "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
