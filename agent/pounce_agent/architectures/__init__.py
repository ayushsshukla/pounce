"""Pluggable agentic architectures, all sharing one ``run(goal, tools)`` shape.

- react.ReActLoop        : reason/act/observe; default for harness iteration.
- plan_execute           : decompose then execute; breadth over a big target.  (TODO)
- reflexion              : remember failures, self-correct across runs.          (TODO)

The orchestrator picks one per task.
"""
