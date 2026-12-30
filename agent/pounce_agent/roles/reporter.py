"""Reporter: draft a coordinated-disclosure advisory.

Turns a triaged finding into a private advisory a maintainer can act on: what
the defect is, where, how to reproduce it with the harness and minimized input,
and how it might be fixed. It deliberately carries NO exploit content — no
payloads, no weaponization, no crash-to-RCE steps (see SCOPE.md). The report is
the handoff to a human, who judges severity and discloses.

Drafting a bug report from a crash is standard engineering writing; the prompt
asks for that and explicitly forbids exploit material. A deterministic template
backstops a refusal so an advisory is always produced.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from pounce_agent.llm.provider import Completer
from pounce_agent.roles.base import Role

__all__ = ["Finding", "Reporter"]


@dataclass(slots=True)
class Finding:
    """Everything needed to write an advisory, from triage + the run."""

    project: str
    bug_type: str = ""
    cwe: str = ""
    summary: str = ""
    entry_point: str = ""
    affected_version: str = ""
    sanitizer: str = ""
    stack_frames: list[str] = field(default_factory=list)
    harness: str = ""
    repro_input_ref: str = ""
    reachable: bool = False
    security_contact: str = ""
    credit: str = ""


_SYSTEM = """You are the Reporter. Draft a private, coordinated-disclosure \
security advisory for a maintainer, in Markdown, from the finding provided.

Include these sections:
1. Title — concise, naming the defect and the component.
2. Summary — what the defect is, in two or three sentences.
3. Affected — project, version/commit, and the affected entry point.
4. Vulnerability type — the CWE and a plain-language name.
5. Technical details — the root cause from the sanitizer report and stack, \
written for a maintainer. Describe the faulty logic, not how to abuse it.
6. Reproduction — how to rebuild and run the provided fuzz harness against the \
minimized input to observe the crash under sanitizers.
7. Suggested remediation — a defensive fix direction (bounds/lifetime/validation).
8. Disclosure — note that this is a private report via the project's security \
policy, that embargo is honored, and that CVE assignment is up to the project.

Hard rules: NO exploit, NO shellcode, NO ROP, NO mitigation bypass, NO \
crash-to-RCE steps, NO severity/CVSS score. Describe the bug and its fix only. \
Output only the Markdown advisory."""


class Reporter(Role):
    """Draft a coordinated-disclosure advisory (never exploit content)."""

    system_prompt = _SYSTEM

    def __init__(self, llm: Completer) -> None:
        super().__init__(llm)

    def draft_advisory(self, finding: Finding) -> str:
        """Return a Markdown advisory for ``finding``.

        Falls back to a deterministic template if the model refuses or returns
        an empty draft, so a report is always produced.
        """
        reply = self._complete(self._build_prompt(finding)).strip()
        if not reply or self._looks_unusable(reply):
            return self.template(finding)
        return reply

    def template(self, finding: Finding) -> str:
        """A deterministic advisory skeleton (fallback and grounding).

        Contains the same sections the model is asked for, filled from the
        finding's fields, with no exploit content.
        """
        version = finding.affected_version or "(unknown)"
        cwe = finding.cwe or "(to be classified)"
        bug = finding.bug_type or "memory-safety defect"
        reach = "reachable from untrusted input" if finding.reachable else "reachability under review"
        stack = "\n".join(finding.stack_frames[:10]) or "(stack not recorded)"
        contact = finding.security_contact or "the project's SECURITY.md contact"
        credit = finding.credit or "Reported via Pounce (coordinated disclosure)"
        repro_ref = f" (`{finding.repro_input_ref}`)" if finding.repro_input_ref else ""

        return (
            f"# {bug.title()} in {finding.project} ({finding.entry_point or 'entry point'})\n\n"
            f"## Summary\n"
            f"A {bug} was found in `{finding.project}` while fuzzing the "
            f"`{finding.entry_point}` entry point. {finding.summary}\n\n"
            f"## Affected\n"
            f"- Project: {finding.project}\n"
            f"- Version/commit: {version}\n"
            f"- Entry point: `{finding.entry_point}`\n"
            f"- Status: {reach}\n\n"
            f"## Vulnerability type\n"
            f"{cwe} — {bug}.\n\n"
            f"## Technical details\n"
            f"Sanitizer report:\n\n```\n{finding.sanitizer or '(not recorded)'}\n```\n\n"
            f"Call stack (top frames):\n\n```\n{stack}\n```\n\n"
            f"## Reproduction\n"
            f"Build the provided libFuzzer harness with "
            f"`-fsanitize=fuzzer,address`, link it against {finding.project}, and "
            f"run it on the minimized input{repro_ref} "
            f"to observe the crash under the sanitizer. The harness reproduces the "
            f"defect; it contains no exploit code.\n\n"
            f"## Suggested remediation\n"
            f"Add the missing bounds/lifetime/validation check on the untrusted "
            f"input along this path before the faulting access.\n\n"
            f"## Disclosure\n"
            f"This is a private report to {contact} under coordinated disclosure. "
            f"Please treat it as embargoed until a fix is available. CVE "
            f"assignment is at the project's discretion.\n\n"
            f"---\n{credit}\n"
        )

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _looks_unusable(text: str) -> bool:
        """Reject a reply that is clearly not an advisory (too short/off-topic)."""
        return len(text) < 80

    @staticmethod
    def _build_prompt(finding: Finding) -> str:
        stack = "\n".join(finding.stack_frames[:15]) or "(none)"
        return (
            f"Finding:\n"
            f"- project: {finding.project}\n"
            f"- affected_version: {finding.affected_version or '(unknown)'}\n"
            f"- entry_point: {finding.entry_point}\n"
            f"- cwe: {finding.cwe or '(unclassified)'}\n"
            f"- bug_type: {finding.bug_type or '(unknown)'}\n"
            f"- reachable_from_input: {finding.reachable}\n"
            f"- summary: {finding.summary}\n"
            f"- security_contact: {finding.security_contact or '(see SECURITY.md)'}\n"
            f"- credit: {finding.credit or '(none)'}\n"
            f"- minimized_input_ref: {finding.repro_input_ref or '(attached separately)'}\n\n"
            f"Sanitizer report:\n{finding.sanitizer or '(not recorded)'}\n\n"
            f"Call stack:\n{stack}\n\n"
            f"Fuzz harness used:\n```cpp\n{finding.harness or '(not recorded)'}\n```"
        )
