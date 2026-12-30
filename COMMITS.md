# Commit style

Clean commits. One logical change per commit. Subject line reads like a human
note, imperative or past tense is fine — match the examples.

**Subject:** short, concrete, names the thing.
**Body:** one or two humanized sentences on what it does and why.

Examples:

```
Added support for AFL

Wires the AFL++ engine into the fuzz runner so harnesses can run under it
instead of only libFuzzer.
```

```
Added the JSON/stdio bridge protocol

The agent and the core now speak a small message set (propose_harness,
run_result, crash) over stdio, so neither side needs to know the other's
language.
```

```
Taught the triage analyst to dedup by stack hash

Crashes that share a top-N frame signature now collapse to one finding, so a
single bug doesn't show up fifty times.
```

Avoid: `wip`, `fix`, `update stuff`, dumps of unrelated changes in one commit.
