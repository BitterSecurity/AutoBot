# Rust Blue triage projection

Status: implementation in progress, 2026-12-12. AutoBot main baseline `dc58dde8`; the corrected Python heuristic reference is proposed in [PR #25](https://github.com/BitterSecurity/AutoBot/pull/25) at `78832b7`.

## Ownership

Two shapes were considered. Manul could calculate a verdict from AutoBot's event JSON, but that would put defensive rule semantics in the desktop host and make another client implement them again. A standalone AutoBot Rust crate keeps the semantics with AutoBot. `rust/autobot-triage` is selected; Manul will consume a versioned result from a qualified local AutoBot service later.

The crate accepts a read-only `TriageContext` containing finding ID, rule names, and a projection of normalized evidence. It has no event store, detector, model, network client, or response executor. `HeuristicTriage::assess` returns owned advisory data. The projection retains only the OCSF fields the Python heuristic reads: event ID, source, primary entity candidates, and numeric severity. The caller must authenticate the sensor and normalize the full event before constructing this context.

`SeverityId` accepts the Python OCSF values 0–6 and 99; `ResponseGrade` accepts 0–4. The heuristic emits grade 0 only. These numeric types prevent an unrecognized wire value from silently becoming a valid finding or response. Rust requires canonical JSON integers; unlike Pydantic, it rejects numeric strings and integral floats. The `TriageDisposition` wire strings include `matched_observation`, `suspected_issue`, and `true_positive`; only the first and `needs_review` can be emitted by this heuristic. Source-event severity is context, not verified impact. A match has zero issue confidence.

The deduplication key sorts rule names but keeps the first nonempty entity from evidence order, with `src_ip`, `actor_user`, `device_host`, and `source` precedence. A blank joined rule name falls back to `unknown` in the key and `rule` in the rationale. The rationale keeps the original rule-name order. This difference is intentional Python parity. `cluster_findings` groups IDs by this key in first-seen cluster order without mutating a finding.

## Acceptance boundary

The fixture in `rust/autobot-triage/fixtures/python_heuristic.json` records three real Python 3.13 `HeuristicTriage` outputs from PR #25, including a matched observation, missing evidence, and a blank rule name. Rust tests compare full verdict values and check clustering and the no-promotion invariant. Before review is ready, run the crate tests, Clippy, format, and a real JSON round trip through the shared build slot. A test result cannot qualify the AutoBot agent, sensor, Decepticon service, or Manul installed UI. Issue [#24](https://github.com/BitterSecurity/AutoBot/issues/24) still tracks an explicit verified transition.

[Verification record](../verification/rust-blue-triage-20261212.md)
