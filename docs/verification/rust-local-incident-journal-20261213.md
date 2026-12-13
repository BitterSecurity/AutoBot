# Rust local incident journal verification

Source branch: `feat/rust-local-incident-journal`, based on fetched AutoBot
`origin/main` `0119125b94aec630419c7c2f8197a38369574519` on 2026-12-13.
This is a source-only development record until the affected tests run. The
journal is not a sensor, incident monitor, investigation agent or release.

| Gate | Result |
| --- | --- |
| Rust source formatting | `rustfmt --edition 2024` on `incident_journal.rs` and the crate root exited 0. |
| Diff whitespace | `git diff --check` exited 0 after source and docs edits. |
| Independent source review | Initial `3f3ede35` review found a replay bug: a no-progress empty poll replaced the preceding page receipt and made an identical retry return `Changed`. A separate reviewer checked fixed head `902b125` and reported static PASS+NOTES: the poll is a receipt-preserving no-op and the regression covers retry after restart. The fix remains unverified until the focused test runs. |
| Focused Linux Rust tests | Not run: Windows C: had 4,945,723,392 bytes free at the last source check, below the 5 GiB shared build admission; the Ubuntu VHDX is on C:. |
| Native Windows Rust tests | Not run for the same headroom reason. The Windows plain-drive prefix and reparse-point tests must run on the native target. |
| Live source, agent and installed desktop | Not in this unit. This module accepts a caller-supplied event-store identity and evidence digest; it does not verify either. |

The focused tests in `incident_journal.rs` cover page replay and restart,
decision persistence and idempotent retry, competing stale decisions, changed
event-store binding, conflicting/omitted replay, cursor non-advancement on
invalid input, no-progress poll followed by replay, and read-only reopening.
They must be executed with the shared build slot on Linux and Windows before
the PR is marked ready. Record the
exact source SHA, command, target path and exit result when that happens.
