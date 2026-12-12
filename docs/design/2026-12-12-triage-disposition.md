# Triage disposition for a rule match

Status: proposed, 2026-12-12. AutoBot source baseline: `dc58dde8`. Tracked by [issue #24](https://github.com/BitterSecurity/AutoBot/issues/24).

The current `HeuristicTriage` receives a finding ID, rule names, and evidence events. It has no verification result or analyst attestation. Before this change, any nonempty evidence tuple produced `true_positive` at confidence 0.5. That label asserted more than the input proved.

The disposition taxonomy now separates a `matched_observation`, a `suspected_issue`, and a `true_positive`. The deterministic heuristic emits only `matched_observation` for a match and `needs_review` when no evidence was supplied. An empty context explains that evidence is missing instead of claiming a match on zero events. Its confidence in an issue is zero because it performs no issue verification. It still reports the maximum source-event severity for context; this is not a verified impact score. It recommends only notification and has no response capability.

No current AutoBot path creates a `suspected_issue` or `true_positive` verdict from explicit verification. Issue #24 remains open for an authenticated verification or analyst-attestation contract and its own regression. Consumers that previously keyed on `true_positive` for a heuristic match must accept `matched_observation` and avoid presenting it as a confirmed finding. This is a behavior and wire-value change in the pre-release Python prototype. A Rust port must carry the same evidence distinction.

[Focused verification](../verification/triage-disposition-20261212.md)
