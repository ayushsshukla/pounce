"""Task routing: which model tier runs which step.

Strong model for synthesis-heavy work, cheap/local model for mechanical steps.
Both are LiteLLM model strings and fully BYO — set them in ``.env``.
"""
from __future__ import annotations

import os

STRONG = os.environ.get("POUNCE_MODEL_STRONG", "anthropic/claude-opus-4-8")
CHEAP = os.environ.get("POUNCE_MODEL_CHEAP", "openai/gpt-4o-mini")

# Which tier each pipeline step uses.
TASK_MODEL: dict[str, str] = {
    "surface_scout": STRONG,
    "harness_smith": STRONG,
    "triage_dedup": CHEAP,
    "triage_classify": CHEAP,
    "reporter": STRONG,
}


def model_for(task: str) -> str:
    """Return the configured model string for a pipeline ``task``."""
    return TASK_MODEL.get(task, CHEAP)
