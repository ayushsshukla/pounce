# Pounce — Project Plan

## 1. One line

An agent-driven hybrid bug finder: coverage-guided fuzzing + bounded model
checking, aimed at the untrusted-input code paths that existing fuzzers of
famous open-source C/C++ libraries don't reach. It emits proofs of
vulnerability, not exploits (see `SCOPE.md`).

## 2. Why it can work

Heavily-fuzzed targets like OpenSSL still ship CVEs every month — in newer code
(QUIC), error/cleanup paths, concurrency, and memory-exhaustion. The documented
reason bugs survive years of fuzzing is thin coverage and stale harnesses. Our
edge is twofold:

1. agents generate **new harnesses for uncovered code**, and
2. a **fuzzer↔symbolic handoff** gets inputs past the hard branches a fuzzer
   stalls on.

The handoff is the novel, publishable core. Everything else is assembly of
known parts.

## 3. Architecture

Two processes, one seam.

```
┌────────────────────────── core/  (C++23, AI-free) ──────────────────────────┐
│  surface   → entry points & reachable sinks (attack surface)                 │
│  fuzz      → coverage-guided engine, mutators, ASan/UBSan/MSan               │
│  symbolic  → CBMC / concolic driver + the handoff (stuck → solve → re-seed)  │
│  triage    → minimize (ddmin), dedup, classify (CWE), optional YARA tags     │
│  bridge    → JSON-over-stdio server                                          │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                     │  JSON / stdio
┌────────────────────────────────────┴─────────────── agent/  (Python, uv) ────┐
│  architectures → ReAct · Plan-and-Execute · Reflexion (pluggable)             │
│  roles         → Surface Scout · Harness Smith · Triage Analyst · Reporter    │
│  harness       → prompt + template synthesis of C/C++ harnesses              │
│  llm           → provider-agnostic layer, LiteLLM, BYO keys, task routing    │
│  bridge        → client to core                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

**Why this split:** harnesses link into the C/C++ target, so they are C/C++ no
matter what. The engine is C++23 for performance and because it eats its own
language. Python holds only the agent glue, where LiteLLM lives and iteration is
fast. The seam is deliberately dumb (JSON over stdio): the agent proposes a
harness as text, the core compiles and runs it.

### 3.1 The AI-agnostic (BYO key) layer

- One interface: `LLMProvider.complete(messages, tools) -> Response`. Nothing
  else knows which model answered.
- **LiteLLM** as the router — one OpenAI-compatible API over OpenAI, Anthropic,
  Gemini, OpenRouter, and local servers (Ollama / vLLM). BYO key via env or a
  `base_url` for self-hosted.
- **Task routing** (`llm/policy.py`): strong model for harness synthesis, cheap
  or local model for dedup/labeling. Controls cost.
- **Prompt cache** keyed by prompt hash → reproducible, cheap reruns.
- **Refusal is a routing event**, not a failure:
  `refuse → reframe to plain testing phrasing → fall back to another provider →
  fall back to the deterministic path (static entry-point analysis + template
  harness)`. The pipeline never stalls on one model's policy.

### 3.2 Multiple agentic architectures

All implement one `Architecture.run(goal, tools)` interface, chosen per task:

- **ReAct** — reason/act/observe loop; default for harness iteration (compile
  error → read → fix).
- **Plan-and-Execute** — decompose a target into a harness plan first, then
  execute; better for breadth over a large library.
- **Reflexion** — keep a memory of what failed (which harnesses degraded
  coverage) and self-correct across runs.

### 3.3 Agent roles (the Pounce runtime team)

- **Surface Scout** — reads the target, ranks untrusted-input entry points, flags
  what current fuzzers miss (via coverage from Fuzz Introspector).
- **Harness Smith** — writes fuzz + CBMC harnesses with input models and
  preconditions for a chosen entry point.
- **Triage Analyst** — minimizes and dedups crashes, assigns CWE, judges
  reachability from real input.
- **Reporter** — drafts the disclosure advisory (no exploit content).

## 4. How the keywords map (honest filter)

| Keyword                | Where it lives                                   | Verdict |
|------------------------|--------------------------------------------------|---------|
| ReAct loops            | `agent/architectures/react.py`                   | core    |
| Multiple architectures | `agent/architectures/` (ReAct/Plan/Reflexion)    | core    |
| Fuzzing                | `core/fuzz/`                                      | core    |
| Attack surfaces        | `core/surface/` + Surface Scout role             | core    |
| YARA rules             | `rules/yara/`, used only to **tag** crashes/code in triage (pattern ID), not to find bugs. Malware-detection tech; kept optional and peripheral. | optional |

(YARA is honestly tangential to vuln discovery — it matches known byte/string
patterns. Useful at most for tagging a crash corpus or spotting known-bad
idioms. Not load-bearing.)

## 5. Roadmap

| Phase | Weeks | Deliverable |
|-------|-------|-------------|
| 0 Scaffold        | now  | repo, this plan, logo, module skeletons        |
| 1 Core fuzzer     | 1–3  | coverage-guided engine + ASan harness runner   |
| 2 Agent + BYO LLM | 2–4  | LiteLLM layer, Harness Smith, ReAct loop        |
| 3 The handoff     | 4–7  | stuck-detection → CBMC/concolic solve → re-seed |
| 4 OpenSSL run     | 7–10 | target uncovered QUIC paths; triage + reports   |
| 5 Write-up        | 10+  | paper on the handoff; disclose any findings     |

The one thing to build *well*, because it's the paper: Phase 3.

## 6. Conventions

- **Commits:** clean, imperative-ish, one change each, with a short humanized
  summary. e.g. `Added support for AFL` / body: "Wires the AFL++ engine into the
  fuzz runner so harnesses can run under it." See `COMMITS.md`.
- **Docs:** C++ via Doxygen (lilim scaffolds it); Python via mkdocs-material +
  docstrings. Document every public header and every agent role.
- **Tests:** not required yet. Structure leaves room for them later.
- **C++23**, `core/` generated and managed with lilim (CMake + Conan/vcpkg).
- **Python** managed with uv.

## 7. Build work division (who builds what)

Independent workstreams, buildable in parallel:

- **WS-A · Core/fuzz** — fuzz engine, coverage, mutators, ASan runner. (C++23)
- **WS-B · Core/symbolic** — CBMC driver, concolic, the handoff. (C++23)
- **WS-C · Core/surface+triage** — entry-point analysis, ddmin, CWE. (C++23)
- **WS-D · Agent/llm** — LiteLLM layer, policy, cache, refusal routing. (Python)
- **WS-E · Agent/arch+roles** — ReAct/Plan/Reflexion, the four roles. (Python)
- **WS-F · Bridge** — the JSON/stdio protocol, both sides.

WS-F is the contract; design it first so A–E build against a frozen seam.
