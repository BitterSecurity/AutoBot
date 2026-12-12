# Triage disposition regression, 2026-12-12

Branch `fix/triage-evidence-state` starts at AutoBot `dc58dde8`; [PR #25](https://github.com/BitterSecurity/AutoBot/pull/25) remains proposed until merge. The test used installed Python 3.13.7 with Pydantic 2.14.4, pytest 9.2.0, and the local Decepticon Core checkout `75e3f1dd` on `PYTHONPATH`. `uv run --no-project` supplied test dependencies without changing the repository lockfile.

The changed `test_assess_produces_advisory_verdict` failed before the production edit with `assert 'true_positive' == 'matched_observation'`. After the edit, all five tests in `packages/autobot/tests/unit/test_triage.py` passed. The test also checks zero issue confidence, retained source severity, evidence IDs, and a notification-only recommendation.

Review found that an empty context still said `matched rule-a on 0 event(s)`. The focused no-evidence test failed before the copy fix with that actual value against `no evidence supplied for rule-a`; all five tests passed after the fix.

`uvx ruff check` and `uvx ruff format --check` passed on both affected source files and the test. `git diff --check` passed. The repository lockfile was not changed.

This is a focused local unit check. It does not run the AutoBot agent or sensor, verify a real issue, or validate Manul's installed desktop UI. Pytest emitted a fixture-loop-scope deprecation warning from its installed plugin; no test failed because of it.
