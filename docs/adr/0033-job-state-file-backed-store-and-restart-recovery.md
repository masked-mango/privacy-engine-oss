# 0033 — Job state: a file-backed store, and restart recovery that fails closed

## Context

`PHASE_6_PLAN.md` §2.5 identifies async run state as "the second stateful
thing in the engine" (after Phase 5's per-subject Vault keys): "trigger
runs and query status" means a run outlives the HTTP request that started
it, which needs somewhere to record what is happening and what happened.
§6.5 decision 1 leaves the persistence model open — "in-memory, file, or
DB... decidable at the step that needs it" — with one hard constraint:
"whichever is chosen, the runbook must state the in-flight-run behaviour
explicitly rather than leaving an operator to discover it during an
incident." This ADR makes that choice and states that behaviour.

## Decision 1 — a file per job, not in-memory and not a database

Rejected in-memory: it loses every in-flight and completed job record the
moment the process exits, silently, unless something else notices. §2.5's
own text calls this out as the trade-off, and a `PHASE_6_PLAN.md` §6
acceptance criterion is a run "recoverable per the runbook — demonstrated,
not described." An in-memory store cannot make that claim true; it can only
be caveated.

Rejected a database: it is a new infrastructure dependency and a new
operational surface, for a project that has, at every prior phase,
persisted its mutable and durable state as files on disk — domain packs,
manifests, the audit log. `CLAUDE.md` §7 requires a one-line justification
for a new dependency; "a job store could use one" is not that justification
when a file store is already consistent with everything else this codebase
does with local state.

Chosen: **one JSON file per job**, under a directory (`FileJobStore(root)`),
written atomically — write to `<job_id>.json.tmp`, then `Path.replace()`
into place — exactly the same temp-then-replace pattern `manifest.py`'s
`write_manifest_atomically` and every `Sink` implementation already use.
One file per job, not one shared file (a JSON map or an append-only log),
because independent files mean independent atomic writes: updating one
job's status never requires reading, holding, and rewriting every other
job's record, and a corrupt or half-written file affects exactly one job,
never the whole store.

## Decision 2 — `JobStore` is a `core/types.py` Protocol, `FileJobStore` is the one implementation

Mirrors the `Sink` protocol's own justification (`CLAUDE.md` §3): "the
orchestrator knows about `Sink`, never about Parquet." A future FastAPI
trigger/status endpoint (Step 5) depends on `JobStore`, never on
`FileJobStore` directly — the same seam `VaultClient` already established
for `transforms/tokenize.py` in Phase 5. `JobRecord`, the protocol's return
type, lives in `core/models.py` rather than `jobs/models.py`, for the exact
reason `VaultKeyConfig` already does: it is the return type of a core
Protocol, and `core/` never imports from a lower layer, so a
`jobs/`-specific type still has to live above `jobs/`.

`FailureKind` (the closed set `"systemic" | "quarantine_rate" |
"gate_block"`, previously defined only in `observability/metrics.py` as a
Prometheus label type) moved to `core/models.py` at the same time, and
`observability/metrics.py` now imports it from there. `JobRecord.
failure_kind` needs the identical three values a metric label already
uses; keeping two independently-typed copies in sync by hand is exactly
the "parallel lists drift" failure `CLAUDE.md` §8 already warns against for
band labels, applied here to a literal type instead of a label list.

## Decision 3 — one `job_id`, doubling as `run_id`, not two identifiers

`JobRecord` has no separate `run_id` field. A caller (Step 5's trigger
endpoint) generates one identifier, uses it as the job's `job_id`, and
passes the identical value to `run_pipeline(run_id=job_id)` (the parameter
`docs/adr/0032` added). The job store, every log line the run emits, the
manifest, and the audit trail then all key off the same value — one join
key across every surface, not `job_id` and `run_id` correlated by a caller
remembering to store the mapping somewhere.

## Decision 4 — state transitions are checked and fail closed, not merely recorded

`create` refuses a duplicate `job_id` rather than silently overwriting.
`mark_running` requires the current status to be `PENDING`; `mark_succeeded`
and `mark_failed` both require `RUNNING`. Any violation raises
`JobStoreError` (a new `SystemicError` subclass, `core/errors.py`) rather
than recording an inconsistent transition. This is the same instinct
`GateOverrideRefusedError` and `DetokenisationAuditRequiredError` already
apply elsewhere in this codebase: a caller relying on job state to answer
"is this run still going" needs that state to be an honest account of what
actually happened, and a store that quietly accepts an out-of-order
transition (e.g. `mark_succeeded` called twice) could report a status that
never really held.

## Decision 5 — restart recovery fails closed, unconditionally, on every `RUNNING` record

The behaviour §2.5 requires be stated explicitly: **a job record surviving
a process restart does not mean the run survived it.** The file persists;
the worker thread executing `run_pipeline()` inside the old process does
not. A fresh process has no way to distinguish "the original run is
somehow still alive" from "the process that was running it is gone" — so
`FileJobStore.recover_interrupted()`, called once at startup, does not try
to distinguish them. Every record still `RUNNING` is transitioned to
`FAILED` with `failure_kind="systemic"`, unconditionally — the same
fail-closed instinct `CLAUDE.md` §1.5 applies to every other state the
engine cannot verify, extended to job state that a restart made
unverifiable.

**Consequence for the runbook (Step 8):** a run in flight when the process
restarts is lost — not silently, and not left forever reporting `RUNNING`,
but recorded as `FAILED` and never automatically retried. Automatic retry
is out of scope for this phase; a human decides whether to re-trigger it,
same as any other systemic failure.

**Single-instance assumption, stated rather than hidden:** this
implementation's instance lock coordinates concurrent calls *within one
process*; it does not coordinate multiple processes writing to the same
store directory. `PHASE_6_PLAN.md` §6.2 already defers Helm/multi-instance
orchestration to a later phase, so a horizontally-scaled deployment sharing
one job-store directory across processes is an explicit, stated limitation
for Step 8's runbook — not a case `FileJobStore` was asked to handle, and
not silently broken by an unstated assumption.

## Consequences

- `FileJobStore.__init__` requires `root` to already exist (mirrors
  `Settings`' "parent directory must exist, the file need not" convention
  for `output_path`/`manifest_path`/`audit_log_path`) — a store pointed at
  a nonexistent directory is a startup configuration error, not something
  to `mkdir` into existence silently.
- Step 5's FastAPI startup sequence must call `recover_interrupted()`
  before accepting new requests, and should log or record a metric
  (`failures_total{failure_kind="systemic"}`) for every record it returns
  — not build that wiring itself here, since `jobs/file_store.py` has no
  reason to import `observability/metrics.py` directly.
- No in-memory `JobStore` implementation was built for this step.
  `FileJobStore` against `tmp_path` is already fast and dependency-free for
  unit tests (unlike Vault, which genuinely needed `FakeVaultClient` to
  avoid a real network dependency in every unit test) — a second
  implementation with no real consumer would be exactly the premature
  abstraction `CLAUDE.md`'s working-method rules warn against.

## Alternatives considered

- **A single JSON file holding a map of all jobs.** Rejected — every
  update would require reading, holding, and rewriting the entire store,
  and file-level atomicity would then couple unrelated jobs' updates
  together for no benefit.
- **An append-only event log per job (event-sourced), mirroring
  `observability/audit.py`.** Considered, since it's this project's other
  append-only pattern. Rejected for job state specifically: the audit
  trail's append-only shape works because entries are genuinely
  independent events with no later state to overwrite; a job's *current*
  status is a single mutable fact, and replaying an event log to answer
  "is this job done yet" on every `get()` call is unnecessary complexity
  for a value the atomic-replace pattern already stores directly.
- **Distinguishing "restart-interrupted" from the three existing
  `FailureKind` values with a fourth label.** Rejected — an
  interrupted job is, in substance, exactly what `"systemic"` already
  means (the engine could not be trusted to complete the run), and adding
  a fourth Prometheus label value for a case that collapses into an
  existing one would violate `docs/adr/0031`'s closed-set discipline for no
  real gain in operator signal.
