<!-- One drawing in adjoining slices, made by art/projects.js in BitterSecurity/.github. Keep the tags touching: whitespace between slices shows up as gaps. -->
<p align="center"
><a href="docs/design"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-hero-compact.webp"><img align="top" src="assets/readme/autobot-hero.webp" width="100%" alt="AutoBot by Bitter Security. Prototype. Blue team defense: an autonomous defense agent, designed as the counterpart to Decepticon."></picture></a
><a href="docs/design"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-nav-design-compact.webp"><img align="top" src="assets/readme/autobot-nav-design.webp" width="20%" alt="Design"></picture></a
><a href="CHAGELOG.md"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-nav-changes-compact.webp"><img align="top" src="assets/readme/autobot-nav-changes.webp" width="20%" alt="Changes"></picture></a
><a href="https://github.com/BitterSecurity/Decepticon"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-nav-decepticon-compact.webp"><img align="top" src="assets/readme/autobot-nav-decepticon.webp" width="20%" alt="Decepticon"></picture></a
><a href="https://github.com/BitterSecurity/Cybertron"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-nav-cybertron-compact.webp"><img align="top" src="assets/readme/autobot-nav-cybertron.webp" width="20%" alt="Cybertron"></picture></a
><a href="https://discord.gg/TZUYsZgrRG"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-nav-discord-compact.webp"><img align="top" src="assets/readme/autobot-nav-discord.webp" width="20%" alt="Discord"></picture></a
><a href="#project-status"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-about-compact.webp"><img align="top" src="assets/readme/autobot-about.webp" width="100%" alt="Detect. Defend. Respond. Evolve. AutoBot is pre-release: Python sensor and investigation prototypes and separate Rust units for matching rules and triage. It is not a supported product, and no release date is announced."></picture></a
><a href="rust"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-today-compact.webp"><img align="top" src="assets/readme/autobot-today.webp" width="100%" alt="What you can try"></picture></a
><a href="rust/autobot-blue"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-rules-compact.webp"><img align="top" src="assets/readme/autobot-rules.webp" width="50%" alt="Rule matching: a read-only Rust crate checks structured events against your rules and rejects malformed ones"></picture></a
><a href="rust/autobot-local-rule-view"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-review-compact.webp"><img align="top" src="assets/readme/autobot-review.webp" width="50%" alt="Offline review: groups rule matches from a local event database into a queue, without changing the database"></picture></a
><a href="rust/autobot-local-rule-view"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-trends-compact.webp"><img align="top" src="assets/readme/autobot-trends.webp" width="50%" alt="Event trends: counts events over time by their source severity, in text, JSON or a script-free HTML page"></picture></a
><a href="docs/design/2026-12-12-triage-disposition.md"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-boundaries-compact.webp"><img align="top" src="assets/readme/autobot-boundaries.webp" width="50%" alt="Read-only by design: a match is an observation, never a confirmed incident. The review tools run no response."></picture></a
><a href="#offline-review-queue"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-start-compact.webp"><img align="top" src="assets/readme/autobot-start.webp" width="100%" alt="Review offline. The command can be copied from the text below."></picture></a
><a href="#planned-capabilities"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-planned-compact.webp"><img align="top" src="assets/readme/autobot-planned.webp" width="100%" alt="Planned, not shipped: threat intelligence, threat hunting, investigation, detection engineering, incident response, automation"></picture></a
><a href="https://github.com/BitterSecurity/Decepticon"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-decepticon-compact.webp"><img align="top" src="assets/readme/autobot-decepticon.webp" width="33.333%" alt="Decepticon, the red team agent AutoBot is designed to answer"></picture></a
><a href="https://github.com/BitterSecurity/.github/blob/main/CONTRIBUTING.md"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-contribute-compact.webp"><img align="top" src="assets/readme/autobot-contribute.webp" width="33.333%" alt="Contribute"></picture></a
><a href="https://github.com/BitterSecurity/AutoBot/security/policy"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-report-compact.webp"><img align="top" src="assets/readme/autobot-report.webp" width="33.333%" alt="Report a vulnerability"></picture></a
><a href="LICENSE"><picture><source media="(max-width: 760px)" srcset="assets/readme/autobot-legal-compact.webp"><img align="top" src="assets/readme/autobot-legal.webp" width="100%" alt="Pre-release prototypes. Not a supported product. Apache-2.0."></picture></a
></p>

## Project status

AutoBot is an open-source defensive security project by [BitterSecurity](https://github.com/BitterSecurity). AutoBot is pre-release. This repository contains Python sensor and investigation prototypes and independent Rust rule-matching and triage units. They are not a supported installed product, and no release timeline is announced.

## Offline review queue

The local offline review queue reads an existing local event database and a
JSONL rules file without changing either. From `rust/autobot-local-rule-view`:

```sh
cargo run --locked --bin autobot-local-review -- \
  --db /private/autobot/events.sqlite3 --rules /absolute/path/rules.jsonl \
  --limit 20 --format text
```

<details>
<summary><b>Offline reviews, reports and trends</b></summary>
<br>

### Queue options

Use `--format json` for machine-readable output, `--rule ID` to include only
events matched by that rule, and `--after N` to resume from `next_cursor`.
The limit (1–50, default 20) applies to events read, not matches; a filtered or
empty page can still have more events. Clusters use the existing heuristic
deduplication over all matching rule IDs and the first available source entity,
and are **page-local**, so the same cluster can appear on multiple pages.
Cluster numbers are only page-local labels; event sequence numbers identify
rows within that database. The display omits rule IDs, event IDs, raw messages,
entity values and source details, but sequence numbers and aggregate counts can
still be sensitive. Severity comes from supplied `severity_id` (or unknown);
it is not independently verified. Matches remain unverified observations with
zero confidence, not confirmed findings or response recommendations. The queue
does not collect data, modify state, verify incidents or execute responses.

### Offline review dashboard

Choose `--format html` to create a single, script-free report. Open it in a
browser without a server. Expand a cluster to see local sequence numbers or
filter the list to repeated matches. Counts always describe the entire page.
A source severity label describes the input, not verified impact.
Use Tab to reach the filter and cluster controls. The “Skip cluster list to
page details” link bypasses the cluster controls when the list is long; use
Shift+Tab to return. Cluster controls can be expanded with Enter or Space.

On Unix, create a fresh private directory so the report cannot overwrite
another file. Keep it private: sequence numbers can be linked to database rows.

```sh
report_dir=$(mktemp -d) || exit 1
cargo run --locked --bin autobot-local-review -- \
  --db /private/autobot/events.sqlite3 --rules /absolute/path/rules.jsonl \
  --format html > "$report_dir/review.html" && printf '%s\n' "$report_dir/review.html"
```

If more events remain, use the displayed `--after` value with the same database
and filters to generate another page. A report is a snapshot, not a live view.

The generated summary, mixed-cluster queue and empty report have a focused
accessibility regression check. From `rust/autobot-local-rule-view`, run:

```sh
cargo test --locked --offline --test review generated_reports_have_accessible_document_semantics -- --exact
```

It requires Python 3 and locally cached Rust dependencies. It parses actual
CLI-generated HTML from deterministic local fixtures and checks document
landmarks, names, references, disclosure labels and control order. It does not
evaluate CSS, keyboard interaction, screen readers or browser rendering, and is
not a complete accessibility audit.

### Aggregate-only reports

Use `--format summary-html` for a standalone overview or `--format summary-json`
for a versioned, machine-readable report. These formats omit individual rows,
event sequences, continuation cursors, rule names, source names and paths.
Small counts may still reveal activity. Review the output before sharing.

`scanned` counts input events on this page. `matched_events` counts each event
that passes the rules and optional `--rule` filter once, even with multiple hits.
`events_by_severity` counts those events **before** grouping by cluster. Its keys
are OCSF source severity IDs (0–6 or 99); absent buckets are zero. An absent
severity is unknown (0). Severity does not establish incident impact.
`repeated_clusters` counts groups with at least two events on this page.
`has_more` indicates more history, not more matches. Use private `--format json`
locally for the continuation cursor. Do not sum cluster counts across pages.

### Historical event trends

From `rust/autobot-local-rule-view`, aggregate the first bounded page of an
existing local event database without rules or writes:

```sh
cargo run --locked --bin autobot-local-trends -- \
  --db /private/autobot/events.sqlite3 --start 2026-01-01T00:00:00Z \
  --end 2026-01-02T00:00:00Z --bucket-seconds 3600 --format json
```

Text is the default; `--format html` produces a self-contained offline dashboard
on stdout (redirect it to a private `.html` file). Expand the native severity
controls to explore counts over time, or expand chronological buckets for their
severity breakdowns; keyboard users can use Tab and Enter or Space. No scripts
or remote resources are needed. `--limit` selects 1–500 events (default 500). The
half-open UTC window `[start, end)` is at most 31 days, divided evenly into
at most 168 whole-second buckets. Every bucket is shown, including empty ones,
in chronological order. Counts reflect events, not incidents or rule matches.
Severity is the event's source-supplied OCSF `severity_id` (0–6 or 99);
missing or null means unknown (0), and invalid values cause an error. It is
not verified impact.

The page is selected in storage order **before** filtering by time; event
timestamps need not follow that order. `has_more` means the storage page was
truncated, and `unusable_timestamps` counts scanned events that could not be
placed in any window. `complete` is true only when neither condition applies;
even then, it describes retained events in this database, not events never
collected or already evicted. Trends omit event identifiers, sequences, source
labels and paths, but timestamps and small counts can still reveal activity.
Review output before sharing.

</details>

<details>
<summary><b>Rust crates</b></summary>
<br>

### Rust Blue sensor foundation

The independent `rust/autobot-blue` crate is a read-only rule matcher under development. It loads a JSONL rule document, compiles literal and `re:` field patterns, and evaluates structured local events with `and`, `or`, `not` and parentheses. A matched rule is an observation, not an incident or verified finding. The crate does not run a monitor, agent, containment action or Decepticon process.

The Rust loader rejects malformed rules instead of silently skipping them as the current Python loader can. Validate a rule file before using it in a local sensor. This crate is not yet an AutoBot release or a Manul integration.

### Rust Blue triage projection

The [Rust triage crate](docs/design/2026-12-12-rust-blue-triage.md) carries only read-only observation verdicts. It does not run a sensor or agent, verify an issue, or execute a response. Its parity gate must pass before a desktop client can use it.

</details>

<details open>
<summary><b>Vision and planned capabilities</b></summary>
<br>

Designed as the defensive counterpart to [Decepticon](https://github.com/BitterSecurity/Decepticon), AutoBot aims to become a personal AI assistant for cybersecurity professionals, supporting threat detection, security investigation, incident response, and defensive automation.

### Vision

**Detect. Defend. Respond. Evolve.**

We envision a future where defensive security is intelligent, accessible, and autonomous.

AutoBot aims to go beyond traditional conversational AI assistants by enabling AI agents to reason about security threats, interact with security tools, and assist with real-world defensive operations.

Our goal is to make advanced defensive security capabilities accessible to individual researchers, security engineers, and organizations.

### Planned Capabilities

- **Personal AI Security Assistant** — A conversational AI companion for defensive cybersecurity tasks.
- **Threat Intelligence** — Research vulnerabilities, indicators of compromise (IOCs), and emerging threats.
- **Threat Hunting** — Investigate suspicious activity and identify potential attack patterns.
- **Security Investigation** — Analyze security events, logs, alerts, and evidence.
- **Detection Engineering** — Assist with developing and improving detection rules.
- **Incident Response** — Support incident triage, investigation, and response workflows.
- **Security Automation** — Integrate with security tools and automate repetitive security operations.
- **Persistent Security Context** — Explore contextual memory for ongoing investigations and security workflows.

These capabilities are planned and subject to change.

</details>

<details>
<summary><b>BitterSecurity ecosystem</b></summary>
<br>

### BitterSecurity Ecosystem

**Three Projects. One Vision.**

| Project | Domain | Description |
|---|---|---|
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Red Team | Autonomous Hacking Agent for Red Team |
| **AutoBot** | Blue Team | Autonomous Defense Agent for Blue Team |
| [Cybertron](https://github.com/BitterSecurity/Cybertron) | Unified Security Intelligence | Autonomous Security Intelligence for Humanity |

AutoBot is envisioned as an independent defensive security agent.

In the long term, it may integrate with Cybertron to enable collaborative offensive and defensive security operations alongside Decepticon.

</details>

## License

The repository is licensed under [Apache-2.0](LICENSE). No supported AutoBot package release is claimed by the source tree.
