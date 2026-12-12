# Local rule candidate view

`autobot-local-rule-view` reads an existing schema-2 AutoBot event database and an explicitly selected JSONL rule file. It evaluates one ascending event page with `autobot-blue::RuleSet` and prints a single versioned JSON receipt. It never creates or migrates the database, imports observations, starts polling, or performs response actions.

```sh
autobot-local-rule-view --db /private/profile/events.sqlite3 --rules /private/profile/rules.jsonl --after 0 --limit 20
```

Both paths must be absolute and refer to existing regular files. The database reader retains its Unix private-parent and Windows leaf reparse-point checks. Rules may contain at most 1 MiB and 128 nonblank lines. Invalid UTF-8 or any malformed rule rejects the whole request. Page size is 1–50; candidate matches are capped at 100 and serialized output at 256 KiB. If either output cap is exceeded, the command exits nonzero without a partial JSON receipt. A caller can retry with a smaller page or rule set. It writes errors only to stderr.

The receipt has `schema_version: 1`, `status: "unverified_candidate_matches"`, `provenance: "source_supplied_unverified"`, `candidates`, `next_cursor`, and `has_more`. Each candidate names stored `event_seq`, `event_id`, `source`, the source-supplied `observed_at`, and rule `rule_id`, `title`, `level`, and `mitre`. A page with no matches still advances its event cursor. These are rule matches against local data, not incidents, confirmed threats, authenticated evidence, or trusted timestamps. Raw event bodies and matched text stay out of the receipt.

`RuleSet::detect` uses a numeric `ts` field when present and otherwise substitutes the detection time. Normalized stored events use RFC 3339 `observed_at`. This CLI discards both `DetectionHit` timestamp fields and reports only the unchanged source-supplied `observed_at` string. It does not convert that value into a trusted detection timestamp.

This is a read-only Rust composition boundary, not Python parity. The Python loader may skip malformed rules; this CLI rejects them. Rule syntax and condition behavior, event-source authentication, a live sensor, scheduled evaluation, persistence of findings, and Manul presentation remain separate integration work. The crate is unreleased at `0.0.0`.
