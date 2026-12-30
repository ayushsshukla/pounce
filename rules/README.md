# rules/yara — optional triage tagging

YARA matches known byte/string patterns. It does **not** find vulnerabilities;
it is peripheral to Pounce. Its only job here is to *tag* things during triage:

- mark a crashing input or corpus entry that matches a known-bad pattern;
- flag risky source idioms (e.g. `strcpy`, hand-rolled length math) to help the
  Surface Scout prioritise, as a hint only.

Nothing in the core or the handoff depends on these rules. Keep them optional.
