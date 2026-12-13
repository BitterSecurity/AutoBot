# Local Rust AutoBot agent port plan

Status: proposed design, 2026-12-13. Source baseline: AutoBot `0119125b` on
`main`. Pull requests [#33](https://github.com/BitterSecurity/AutoBot/pull/33)
and [#34](https://github.com/BitterSecurity/AutoBot/pull/34) are open proposals
and are not part of this baseline. This document defines acceptance work. It
does not claim a running Rust sensor, incident monitor, or investigation agent.

## Product boundary

AutoBot owns defensive observations, rule decisions, incidents, investigation
checkpoints, and their source evidence. Manul owns the local profile, the
user's source and model grants, process supervision, and a read-only view of
AutoBot's versioned output. An AutoBot rule match remains a matched observation
until a separate incident decision records the evidence and its status. A
model's assessment is distinct from a verified issue or a response action.

| Shape | State owner | Decision |
| --- | --- | --- |
| Embed the defensive agent in Manul | Manul would write AutoBot's events, incidents, and checkpoints. | Rejected. It would split source ownership between the public AutoBot package and the desktop host. |
| Ship an AutoBot Rust CLI and local service | AutoBot writes its private profile store; Manul selects and supervises a pinned installation through a versioned contract. | Chosen. The same service can be checked without Manul, and the desktop does not become the agent's database writer. |

The service must bind a caller-owned source grant to the opened file identity
and a profile-private store before it reads. A loopback address, executable
name, or responsive health route does not prove that the expected service
replied. The desktop must compare a pinned executable or package identity,
observe process identity, and bind the protocol response to that installation.
External model disclosure needs a separate explicit grant from local reading.

## Source and parity inventory

| Current source at `0119125b` | Observed behavior | Rust port and remaining proof |
| --- | --- | --- |
| `examples/local-sensor/blue_receiver.py` | Normalizes sensor records, stores event history, offers event queries and request-body previews. | `autobot-local-log-reader`, `autobot-local-telemetry`, `autobot-local-events`, and `autobot-local-blue-pipeline` cover bounded file pages, normalization, SQLite history, and one-shot import. They do not authenticate a live source, offer the Python receiver's full API, or qualify its body store. |
| `examples/local-sensor/blue_monitor.py` | Persists a consume cursor, watch queue and results, incidents, analysis state, notifications, and coverage. It runs consume, watch, and analysis loops. | `autobot-blue` evaluates read-only rules; `autobot-triage` projects a heuristic verdict. No merged Rust monitor owns the full incident lifecycle or its persistent work queues. The Rust rule loader rejects malformed rules that the Python loader may skip. |
| `packages/autobot/autobot/agent/tools/blue_sensor.py` | Five bounded HTTP reads: `scan`, `events`, `search`, `timeline`, and `body`. | Implement equivalent typed reads over an admitted local store. Avoid model-selected URLs and arbitrary database paths. Body previews need their own provenance and byte limit. |
| `packages/autobot/autobot/agent/autobot.py` | Builds the Python `autobot` graph with those five read tools, a prompt, a model, and ordered middleware. | No merged Rust crate constructs or runs this agent. A graph port must keep the read-only tool set, cancellation, stream events, and checkpoint behavior observable. |
| `packages/autobot/autobot/agent/models.py` | Chooses a shared LiteLLM gateway when configured, otherwise a standalone model and ordered fallbacks. | Add an operator-selected local or gateway route with a separate disclosure grant. Test missing credentials, provider failure, fallback order, and token accounting before enabling an investigation. |
| `packages/autobot/autobot/agent/middleware/` | Wraps untrusted output, checks prompt injection, enforces token and step budgets, summarizes, uses conditional prompt caching, and patches tool calls. | Port the ordered behavior with recorded Python cases. Preserve quarantine provenance and failure modes; a copied prompt alone cannot replace these checks. |

The current Rust CLI `autobot-local-events` reads an existing database.
`autobot-local-log-import` imports one page and exits. Neither is a sensor or
agent. Proposed #33 follows one selected log; proposed #34 adds local event
search. Both need their own merge and local verification before the port may
depend on them. Existing Python integrations remain the behavioral reference
until a measured Rust replacement passes the same flow.

## State contracts to implement

These are proposed Rust domain types. They must be versioned before the CLI
publishes them. Each persistent ID belongs to one AutoBot profile and store.

| Type | Required fields and owner | Invariant |
| --- | --- | --- |
| `SourceGrant` | Manul supplies profile ID, canonical source identity, allowed read action, purpose, and expiry; AutoBot stores the accepted grant ID and source binding. | Recheck the opened handle and grant before each read. Replacement or revocation stops future reads without deleting history. |
| `ObservationRef` | AutoBot stores source ID, file instance, byte range or receiver sequence, event ID, observed time, receipt time, and raw digest. | The source timestamp and local receipt time stay separate. A cursor advances only after the event transaction commits. |
| `RuleCandidate` | AutoBot stores rule ID and revision, exact observation refs, detection time, and `matched_observation` state. | Duplicate replay gives the same candidate identity. A match cannot imply an incident or verified issue. |
| `IncidentRecord` | AutoBot stores candidate refs, decision state, evidence revision, analysis state, and notification cursor. | A state transition records who or what decided it; retries cannot create a second incident or erase an earlier source revision. |
| `InvestigationCheckpoint` | AutoBot stores incident ID, agent and tool contract version, model route, message and tool event cursor, budget state, status, and source digest. | Cancel, restart, and resume retain the same incident scope. A legacy Python checkpoint is read-only until migration is proven. |

Manul receives bounded projections with IDs, states, timestamps, and source
digests. AutoBot keeps raw log bodies, model credentials, and checkpoints in a
profile-private directory. A read cursor is not a grant to start, resume, or
respond. Response actions require a later, separate authorization contract.

## Verifiable delivery order

1. **Finish local source observation.** Qualify one selected Rust log follower
   against a real local file. Verify append, incomplete lines, rotation,
   truncation, replacement, restart, duplicate replay, source revocation, and
   private Windows profile ACLs. Keep #33 and #34 as proposed until merged.
2. **Persist candidate and incident transitions.** Consume an event page and
   rule revision in one bounded step. Commit the rule candidate, incident
   decision, consume cursor, and notification cursor with idempotent retry.
   Compare decisions with recorded Python monitor cases. Show monitor failure
   and missing evidence as explicit states.
3. **Port the five read tools.** Bind each tool to the accepted store and
   source grant. Test exact filters, pagination, body preview caps, invalid
   paths, cancellation, and cross-profile access with a real temporary store.
4. **Port the agent graph and middleware.** Use recorded Python input and
   output cases for model selection, tool calls, prompt injection, quarantine,
   budgets, fallback, and summarization. Run a complete investigation with a
   local mock model, then an operator-selected real route. Record model
   disclosure, cost, and failures separately from incident truth.
5. **Qualify durable investigation.** Persist a checkpoint, terminate the
   service during a tool call, restart, and resume only the same incident and
   source revision. Test cancellation, duplicate requests, lost connectivity,
   and unsupported Python checkpoints. No completed status may be inferred
   from a disconnected service.
6. **Connect Manul and package.** Publish a versioned Rust CLI or loopback
   protocol for status, sources, event pages, candidates, incidents, and
   investigation pages. Have Manul select a pinned AutoBot binary, grant one
   local source, start and stop its process, and display its actual state.
   Measure the desktop flow in Ego Lite, then test a native Windows installer
   and WebView2 against a real file, service restart, profile isolation,
   resource hashes, and an existing-profile upgrade.

Each unit needs a small PR with source revision, actual local command, result,
and remaining limits. The Rust crates stay unreleased until their own
compatibility checks pass. The public desktop must not call AutoBot fully
Rust merely because one event page or rule candidate appears.

## Open decisions

- Choose the Rust agent framework only after testing its tool, stream,
  checkpoint, cancellation, and middleware hooks against the five Python
  tools. The current local crates do not establish that contract.
- Define the file grant and private directory behavior on native Windows,
  including mapped drives and reparse points, before live observation.
- Decide whether request-body capture remains a separate trusted sensor
  process. The current Rust log importer does not capture request bodies.
- Specify a stable service identity handshake and authenticated local channel
  before Manul supervises a long-running process. Loopback reachability is
  insufficient.

## Source pointers

AutoBot `0119125b`: `packages/autobot/autobot/agent/autobot.py`, `models.py`,
`tools/blue_sensor.py`, `middleware/`, `examples/local-sensor/blue_receiver.py`,
`blue_monitor.py`, `rust/autobot-blue/`, `rust/autobot-triage/`,
`rust/autobot-local-log-reader/`, `rust/autobot-local-telemetry/`,
`rust/autobot-local-events/`, and `rust/autobot-local-blue-pipeline/`.
The earlier Python agent design is
[agent runtime](2026-10-26-agent-runtime.md); it does not qualify a Rust port.
