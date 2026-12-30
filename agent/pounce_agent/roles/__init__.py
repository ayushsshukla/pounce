"""The Pounce runtime team. Each role is a focused agent with its own prompt.

All prompts ask only standard software-testing questions (write a harness,
classify a crash). None asks the model to find or build an exploit — see
SCOPE.md. That framing is what keeps providers from refusing.

Roles
-----
SurfaceScout   : rank untrusted-input entry points; flag what fuzzers miss.
HarnessSmith   : synthesize fuzz + CBMC harnesses for a chosen entry point.
TriageAnalyst  : minimize, dedup, classify (CWE) crashes the core produced.
Reporter       : draft the disclosure advisory (no exploit content).
"""
