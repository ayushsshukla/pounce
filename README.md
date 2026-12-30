<p align="center">
  <img src="assets/logo.svg" width="128" alt="Pounce logo">
</p>

<h1 align="center">Pounce</h1>

<p align="center">
  <em>The fuzzer corners the bug. Pounce finishes it.</em>
</p>

<p align="center">
  An agent-driven hybrid bug finder for memory-safety vulnerabilities in
  open-source C/C++ libraries. Coverage-guided fuzzing and bounded model
  checking, pointed at the code existing fuzzers don't reach.
</p>

---

## What Pounce is

Pounce finds **vectors, not weapons**. It locates reachable, untrusted-input
code paths, drives them to crash under sanitizers, proves the crash with a
minimized input, and drafts a disclosure report. It stops there. It does not
develop exploits, and it only runs against targets you are authorized to test.
See [`SCOPE.md`](SCOPE.md).

## How it works

```
 target source
      │
      ▼
 [surface]  attack-surface + entry-point analysis          (core, C++23)
      │
      ▼
 [agent]    LLM proposes harnesses for uncovered code       (agent, Python)
      │
      ▼
 [fuzz]     coverage-guided fuzzing, ASan/UBSan/MSan        (core, C++23)
      │        │
      │        └── stuck on a hard branch? ───────────┐
      ▼                                               ▼
 [triage]   minimize · dedup · classify (CWE)    [symbolic]  CBMC / concolic
      │                                               │  solves the branch,
      ▼                                               └─ re-seeds the fuzzer
 proof-of-vulnerability + draft advisory  ───────────────────► you
```

The engine (`core/`) runs with **zero AI**. The agent layer only accelerates
harness-writing and triage — a crash is a crash no matter which model proposed
the harness. See [`PLAN.md`](PLAN.md) for the full architecture.

## Layout

| Path       | What                                                        | Language |
|------------|-------------------------------------------------------------|----------|
| `core/`    | fuzzer, symbolic/CBMC driver, surface analysis, triage      | C++23    |
| `agent/`   | agentic orchestration (ReAct & friends), harness synthesis  | Python   |
| `agent/pounce_agent/llm/` | provider-agnostic LLM layer (BYO keys)       | Python   |
| `rules/`   | optional YARA tags for triage                               | —        |
| `targets/` | per-target harness configs (no vendored source)             | —        |
| `assets/`  | logo and brand                                              | —        |

## Status

Early scaffold. The C++ core is generated with
[lilim](https://gitlab.com/ayushsshukla/lilim). Python is managed with
[uv](https://docs.astral.sh/uv/). Tests come later.

## License

MIT © Ayush Shukla
