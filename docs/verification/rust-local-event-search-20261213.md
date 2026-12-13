# Local event search verification

Baseline: AutoBot origin/main `aa36d01b5b614e5fded8395d90ff98f08444751b`
in a separate task worktree. This change reads only local defensive history.

## Test-first signal

The actual SQLite CLI regression
`search_reads_exact_matches_newest_first_from_existing_sqlite` was committed
before production code as `0933f376148701ad62b9f5ecb240e2ff0946bd0c`.
It writes three events and asks the real CLI for exact request ID matches,
newest-first pagination, and unchanged unverified provenance and raw text.
The first focused run used
`bash /home/catow/.local/bin/with-build-slot --focused cargo test --locked
--manifest-path rust/autobot-local-events/Cargo.toml --test read_cli
search_reads_exact_matches_newest_first_from_existing_sqlite -- --nocapture`.
It exited 101 with 0 passed and 1 failed. The actual CLI returned
`expected status or page. Usage: autobot-local-events <status|page> ...`.
The failure measured the missing command rather than a mocked query.
With the typed reader and CLI present, the same focused command passed:
1 passed, 0 failed, 0.05 seconds. The output preserved the unverified
provenance and raw text while returning exact matches in descending local
sequence order.

## Gates

`bash /home/catow/.local/bin/with-build-slot cargo test --locked
--manifest-path rust/autobot-local-events/Cargo.toml` passed 8 library tests
and 6 CLI tests. The CLI tests use actual SQLite files and subprocesses.
They cover exact indexed source, request ID and trace ID matches, literal `%`,
newest-first order, positive `before` pagination, limits and invalid input,
old or forged schemas, Unix symlink refusal, preserved hostile raw text and
unverified provenance. Search leaves database bytes, size, modification time
and the parent directory entry set unchanged in the ordinary DELETE-journal
fixture. The tests do not claim concurrent WAL sidecar immutability.

`cargo clippy --locked --manifest-path rust/autobot-local-events/Cargo.toml
--all-targets -- -D warnings` passed through the shared build slot.
`cargo fmt --all -- --check` and `git diff --check` passed. C: had about
15 GiB free after these Linux gates, above the 5 GiB floor.

Pending: native Windows tests against the same source, executable hash and
target path. No source authorization, Python sensor receiver sequence,
installed profile ACL, agent, model, network sensor or package release is
claimed.
