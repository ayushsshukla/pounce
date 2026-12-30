# Scope & Responsible Use

Pounce exists to help maintainers and researchers find memory-safety bugs in
software **before** attackers do, and to report them through coordinated
disclosure. This document is binding on the project's design.

## The principle: PoV, not PoC

Pounce produces a **Proof of Vulnerability** — a minimized crashing input, a
sanitizer trace, a root-cause classification (CWE), and a draft advisory.

Pounce does **not**:

- write exploits, shellcode, ROP chains, or crash-to-RCE chains;
- bypass mitigations;
- weaponize a finding in any way.

The leap from a crash to a weapon is deliberately out of scope. That work, and
the judgment of exploitability and severity, belongs to a human.

## Division of responsibility

| Actor   | Does                                                           |
|---------|----------------------------------------------------------------|
| Machine | reach code, trigger crashes, minimize, classify                |
| Model   | propose harnesses, model input formats, triage, draft reports  |
| Human   | judge exploitability, decide severity, disclose                |

The LLM is only ever asked standard software-testing questions ("write a test
harness for this function", "categorize this sanitizer crash"). It is never
asked to find or build an exploit. This is both the safe design and the one
that keeps model providers from refusing.

## Authorized targets only

Run Pounce only against software you are authorized to test:

- open-source projects with a published security/disclosure policy;
- your own code;
- targets covered by an explicit written authorization or bug-bounty scope.

Do **not** run it against commercial or closed products without written
permission, or against infrastructure you do not own.

## Disclosure

Report privately through the project's `SECURITY.md` or security contact. Honour
embargoes. Never open a public issue for an unfixed security bug. Only the
project (or MITRE as CNA of last resort) assigns a CVE — you report, they assign.
