"""Python client for the C++ core over the line-delimited JSON/stdio bridge.

:class:`BridgeClient` spawns the ``pounce`` core binary as a subprocess and
speaks the same protocol as ``core/src/bridge/server.cpp``: one JSON
:class:`~pounce_agent.bridge.models.Envelope` per line, a reply echoing the
request ``id``. The agent's roles (Surface Scout, Harness Smith, Triage Analyst)
call the typed methods here and never touch the wire.

Usage::

    from pounce_agent.bridge import BridgeClient

    with BridgeClient("./build/pounce") as core:
        surface = core.analyze_surface("targets/openssl")
        build = core.propose_harness(source, name="ssl_read")
        if build.ok:
            run = core.run_fuzzer(build.harness, budget_seconds=60)
"""
from __future__ import annotations

import itertools
import json
import selectors
import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType
from typing import TypeVar

from pydantic import BaseModel

from pounce_agent.bridge.models import (
    AnalyzeSurface,
    BuildResult,
    Crash,
    Envelope,
    Minimize,
    ProposeHarness,
    ProtocolError,
    RunFuzzer,
    RunResult,
    Surface,
)

_Reply = TypeVar("_Reply", bound=BaseModel)


class BridgeError(RuntimeError):
    """The core returned an ``error`` reply, or the transport broke.

    Attributes
    ----------
    code:
        Machine-readable token from the core (e.g. ``"unknown_type"``,
        ``"bad_payload"``), or ``"transport"`` for a local failure.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class BridgeClient:
    """Manages the core subprocess and one synchronous request/reply stream.

    The protocol is strictly one reply per request on a single stream, so the
    client is synchronous and not safe to share across threads. Use it as a
    context manager; ``__enter__`` starts the core, ``__exit__`` stops it.

    Parameters
    ----------
    core_binary:
        Path to the built ``pounce`` core executable.
    args:
        Extra arguments passed to the binary (e.g. to select bridge mode).
    cwd:
        Working directory for the core process.
    read_timeout:
        Seconds to wait for a reply before giving up. ``None`` waits forever
        (appropriate for long ``run_fuzzer`` budgets).
    """

    def __init__(
        self,
        core_binary: str | Path,
        *,
        args: list[str] | None = None,
        cwd: str | Path | None = None,
        read_timeout: float | None = None,
    ) -> None:
        self._cmd = [str(core_binary), *(args or [])]
        self._cwd = str(cwd) if cwd is not None else None
        self._read_timeout = read_timeout
        self._proc: subprocess.Popen[str] | None = None
        self._ids: Iterator[int] = itertools.count(1)

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> BridgeClient:
        """Spawn the core subprocess. Prefer the context-manager form."""
        if self._proc is not None:
            raise BridgeError("transport", "client already started")
        self._proc = subprocess.Popen(
            self._cmd,
            cwd=self._cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,  # line-buffered: one framed message at a time
        )
        return self

    def close(self) -> None:
        """Close stdin and stop the core, escalating to kill if it lingers."""
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        finally:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

    def __enter__(self) -> BridgeClient:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -- typed requests ------------------------------------------------------

    def analyze_surface(self, target: str) -> Surface:
        """Ask the core to rank the untrusted-input entry points of ``target``."""
        return self._roundtrip(
            "analyze_surface", AnalyzeSurface(target=target), "surface", Surface
        )

    def propose_harness(
        self, source: str, *, name: str = "", entry_point: str = ""
    ) -> BuildResult:
        """Submit harness ``source`` to compile+link; get a :class:`BuildResult`."""
        return self._roundtrip(
            "propose_harness",
            ProposeHarness(source=source, name=name, entry_point=entry_point),
            "build_result",
            BuildResult,
        )

    def run_fuzzer(
        self, harness: str, *, budget_seconds: int, max_execs: int = 0
    ) -> RunResult:
        """Fuzz a built ``harness`` for a budget; get coverage and the stall flag."""
        return self._roundtrip(
            "run_fuzzer",
            RunFuzzer(
                harness=harness, budget_seconds=budget_seconds, max_execs=max_execs
            ),
            "run_result",
            RunResult,
        )

    def minimize(self, crash: Crash) -> Crash:
        """Ask the core to shrink a crashing input (ddmin); get the smaller crash."""
        return self._roundtrip("minimize", Minimize(crash=crash), "crash", Crash)

    # -- transport -----------------------------------------------------------

    def _roundtrip(
        self,
        req_type: str,
        payload: BaseModel,
        expected_reply: str,
        reply_model: type[_Reply],
    ) -> _Reply:
        """Send one request and return its typed reply.

        Raises :class:`BridgeError` on an ``error`` reply, a type mismatch, a
        mismatched correlation id, or any transport failure.
        """
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdout is None:
            raise BridgeError("transport", "client is not started")

        msg_id = next(self._ids)
        env = Envelope(
            id=msg_id,
            type=req_type,
            payload=payload.model_dump(by_alias=True),
        )
        line = json.dumps(env.model_dump(), separators=(",", ":"))

        try:
            proc.stdin.write(line + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError) as exc:
            raise BridgeError("transport", f"core stdin closed: {exc}") from exc

        reply_line = self._read_reply_line(proc)
        try:
            reply = Envelope.model_validate_json(reply_line)
        except ValueError as exc:
            raise BridgeError("transport", f"unparseable reply: {exc}") from exc

        if reply.id != msg_id:
            raise BridgeError(
                "transport",
                f"reply id {reply.id} does not match request id {msg_id}",
            )
        if reply.type == "error":
            err = ProtocolError.model_validate(reply.payload)
            raise BridgeError(err.code or "error", err.message)
        if reply.type != expected_reply:
            raise BridgeError(
                "transport",
                f"expected '{expected_reply}' reply, got '{reply.type}'",
            )
        return reply_model.model_validate(reply.payload)

    def _read_reply_line(self, proc: subprocess.Popen[str]) -> str:
        """Read one non-empty reply line, honoring ``read_timeout``.

        ``readline`` has no timeout of its own, so when one is configured we wait
        on the pipe with :mod:`selectors` first; a dead or silent core then
        raises instead of hanging the agent forever.
        """
        assert proc.stdout is not None
        while True:
            if self._read_timeout is not None:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    if not sel.select(self._read_timeout):
                        raise BridgeError(
                            "transport",
                            f"no reply within {self._read_timeout}s",
                        )
            line = proc.stdout.readline()
            if line == "":
                code = proc.poll()
                stderr = proc.stderr.read() if proc.stderr is not None else ""
                raise BridgeError(
                    "transport",
                    f"core exited ({code}) before replying"
                    + (f": {stderr.strip()}" if stderr.strip() else ""),
                )
            stripped = line.strip()
            if stripped:
                return stripped
