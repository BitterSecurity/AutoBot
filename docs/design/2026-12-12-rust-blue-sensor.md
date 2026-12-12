# Rust Blue sensor contract

Status: first independent Rust unit, 2026-12-12. Source baseline: AutoBot `dc58dde8`.

AutoBot's Python `bluecell/rule_match.py` reads a JSONL rule set and evaluates it against normalized events. The whole-app Rust analysis found nine units and marked `bluecell/` blocked for a mechanical bridge because its condition evaluator uses dynamic code and its patterns are runtime data. This unit replaces that evaluator with a bounded parser and compiles patterns at load time. It does not run a monitor, model, response action, or Decepticon process.

Two module shapes were considered. Embedding the matcher in Manul would make the desktop host own AutoBot's rules and require each consumer to repeat them. A standalone AutoBot Rust crate keeps rule ownership with AutoBot and lets Manul read its versioned results later. The latter is selected.

`RuleSet::from_jsonl` takes a UTF-8 rule document and returns a compiled, immutable set or a line-numbered error. `RuleSet::detect` takes one structured JSON event and a supplied detection timestamp and returns only matched rule IDs, metadata, matched fields and timestamps. Input is read-only and no result claims an incident or a verified finding. Invalid regexes, unknown condition names and malformed rules fail the load rather than silently disabling detection. This differs deliberately from the Python loader's skip-on-error behavior and needs explicit compatibility treatment before replacement.

The event field path uses dot-separated JSON object keys. String matching is case-insensitive; a `re:` prefix selects a regular expression, otherwise the pattern is a literal substring. Rust's `regex` dialect does not accept every Python expression, so the loader reports unsupported patterns and the parity replay must decide whether to translate them. Conditions support names, `and`, `or`, `not` and parentheses, with 256 tokens and 32 nesting levels as bounds. A caller must bind every result to its original event ID and local sensor source before displaying evidence. The crate does not infer a source, permission, or device identity from the event body.

The next parity gate is to replay the Python sample rules and sensor fixtures through both runtimes, resolve documented differences, then connect a persistent Rust event reader and a Manul read-only incident view. A Rust AutoBot agent and native package qualification remain separate gates.
