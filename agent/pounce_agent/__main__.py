"""Pounce agent CLI entry point.  Run with: uv run pounce-agent --help"""
from __future__ import annotations

import typer

app = typer.Typer(help="Pounce agent: orchestrates harness synthesis and triage.")


@app.command()
def run(target: str, surface: str = "all") -> None:
    """Run the agent against a built target (stub).

    Connects to the C++ core over the stdio bridge, asks the Surface Scout to
    rank entry points, then drives the Harness Smith via a chosen architecture.
    """
    typer.echo(f"[pounce] would analyze {target} (surface={surface}) — WS-E/WS-F TODO")


if __name__ == "__main__":
    app()
