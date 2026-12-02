# 0032 — Concurrency-safe `run_id` binding via `bound_run_id`

## Context

`PHASE_6_PLAN.md` §1.2 flagged a defect in `observability/logging.py`'s own
docstring: it claimed `run_id` was "bound once at CLI entry," which was true
only because the CLI has always been a single-shot process that binds and
then exits. That assumption breaks the moment any caller reuses a worker
across unrelated invocations — the case this phase exists to prepare for,
since Step 5 puts a FastAPI server in front of `run_pipeline()`, and a
synchronous, CPU/IO-bound pipeline run under `asyncio` has to go through
`loop.run_in_executor`, not `asyncio.to_thread`.

That distinction matters specifically because Python's `contextvars` are
already thread-local — concurrent execution on genuinely different threads
was never the risk. `asyncio.to_thread` copies the calling context into the
worker thread, so nothing leaks there either. `loop.run_in_executor`, by
contrast, schedules onto a shared `ThreadPoolExecutor` with **no** context
isolation between unrelated submissions: if one call binds `run_id` via a
bare `structlog.contextvars.bind_contextvars()` and returns without
unbinding, the next unrelated call the executor happens to schedule onto
that same pooled OS thread inherits it — sequential reuse of one thread, not
concurrent interleaving, is the actual failure mode.

## Decision 1 — `bound_run_id()` wraps `structlog.contextvars.bound_contextvars`, never a bare bind

```python
@contextmanager
def bound_run_id(run_id: str) -> Iterator[None]:
    with structlog.contextvars.bound_contextvars(run_id=run_id):
        yield
```

`bound_contextvars` (structlog ≥21.4.0, confirmed present at the installed
24.4.0) binds on enter and **restores whatever was bound before** on exit —
success or exception alike. That restore-on-exit guarantee, not thread-local
isolation by itself, is what prevents the leak: a call that raises still
exits its `with` block and still clears its own binding before the thread
becomes free for a later, unrelated call to reuse it. `bound_run_id` is now
the *only* sanctioned way `run_id` reaches a log line anywhere in this
codebase — no call site is permitted to call `bind_contextvars` directly.

## Decision 2 — every `run_id`-emitting entry point moves onto it, not only the new server path

Two existing call sites had the same latent gap, at different severities:

- **`cli.py`'s `classify_cmd`**: already generated a `run_id` and logged it
  on success, but the `except PrivacyEngineError` error-path log line
  (`log.error("classify_run_failed", ...)`) carried **no** `run_id` at all —
  a gap in single-process CLI use today, not only a future-server risk.
  Fixed by wrapping the whole classify body (both the try/except and the
  success log) in `with bound_run_id(str(run_id)):`.
- **`cli.py`'s `run_cmd`**: identical shape, same fix. The explicit
  `run_id=manifest.run_id` kwarg on the success log line was removed — it's
  now redundant with the bound context, and keeping both would let the two
  values silently drift if a future edit changed one but not the other.
- **`orchestrator.py`'s `run_pipeline()`**: previously generated its own
  `run_id` internally with no caller override and no binding at all around
  its own ~400 lines of execution — every log line *inside* orchestration
  (classification, transform application, validation, sink writes) carried
  no `run_id` whatsoever before this change, independent of the CLI-vs-server
  question.

## Decision 3 — `run_pipeline()` gains a caller-supplied `run_id`, via a rename-and-wrap, not an inline re-indent

`run_pipeline()` now accepts `run_id: str | None = None`. When omitted, one
is generated (`uuid.uuid4()`), preserving every existing caller's behaviour
unchanged. The implementation is a thin public wrapper:

```python
def run_pipeline(*, ..., run_id: str | None = None) -> RunManifest:
    resolved_run_id = run_id if run_id is not None else str(uuid.uuid4())
    with bound_run_id(resolved_run_id):
        return _run_pipeline(..., run_id=resolved_run_id)

def _run_pipeline(*, ..., run_id: str) -> RunManifest:
    ...  # original ~400-line body, unchanged, using the run_id param
```

Rejected re-indenting the entire original function body under a `with`
block in place — a large mechanical diff across ~400 lines of pipeline logic
is exactly the kind of change where a stray indentation slip is easy to
introduce and hard to spot in review. The rename-and-wrap keeps the diff to
the function signature and a few lines, and is fully transparent to callers:
all 39 existing call sites were verified unchanged (all pre-existing tests
passed with no modification beyond the two CLI call sites above, which
needed the `run_id=` passthrough for the same reason `record_run_outcome`
needed the manifest).

This also gives a future FastAPI handler (Step 5) the hook it needs: a
request can generate its own `run_id` up front, return it to the caller
immediately (e.g. in a 202 response), and pass it through to
`run_pipeline(..., run_id=that_id)` so the value logged, the value in the
manifest, and the value returned to the API caller are guaranteed identical
— never three independent values that could drift.

## Decision 4 — verified against real thread-pool reuse, not asserted

`tests/unit/test_observability_logging.py` reproduces the actual failure
shape with a single-worker `ThreadPoolExecutor` (guarantees two sequentially
submitted tasks run on the literal same OS thread) and asserts an unbound
second task does **not** inherit the first task's `run_id`. A second test
fires 12 concurrent runs across a 4-worker pool (forcing real reuse) and
asserts all 120 captured log lines carry exactly their own run's `run_id`.
Before trusting either test, the *old* unsafe pattern (a bare
`bind_contextvars` with no matching unbind) was manually reproduced in
isolation and confirmed to leak under the identical shape — then confirmed
the new `bound_run_id` pattern does not, under the same script. A fifth test
confirms nested bindings restore the outer value correctly when the inner
block raises.

`structlog.testing.capture_logs()` was considered and rejected for this
suite: it is documented as not thread-safe, and was verified empirically to
strip `merge_contextvars` from the processor chain entirely, so it cannot
observe a bound `run_id` at all. All five tests use a hand-rolled,
lock-guarded capture processor instead, with `merge_contextvars` kept first
in the chain.

Because every test in this file calls `structlog.configure()` directly (a
process-wide mutation, with no automatic per-test reset) to install that
capture processor, an `autouse=True` fixture restores the real
`configure_logging()` setup after every test in the file, success or
failure alike — otherwise this file's test-only configuration would leak
into whichever test in the suite happened to run next. The one other test
that reconfigures structlog outside this file
(`test_orchestrator.py::test_run_pipeline_logs_carry_the_supplied_run_id_via_bound_context`)
uses a local `try/finally` around the same restoration instead of a
file-wide fixture, since `test_orchestrator.py` is otherwise unrelated to
logging and an `autouse` fixture there would be surprising to the other 30+
tests in that file.

## Consequences

- `orchestrator.py`'s public surface changes by one optional keyword
  argument; no existing caller needed to change.
- `cli.py`'s two commands (`classify`, `run`) each wrap their body in
  `bound_run_id`, closing the previously-unbound error-log gap in both.
- Step 5's FastAPI handler can generate a `run_id`, hand it to
  `run_pipeline()`, and rely on every log line the run produces — regardless
  of which pooled thread executes it — carrying that exact value.
- `observability/logging.py`'s module docstring and `bound_run_id`'s own
  docstring were rewritten to state the current (not the stale "bound once
  at CLI entry") behaviour, per §1.2's explicit flag that this project has
  already had to correct this same kind of drifted comment more than once.

## Alternatives considered

- **`asyncio.to_thread` instead of `run_in_executor`.** Would sidestep the
  leak by copying context automatically, but Step 5's plan already commits
  to `run_in_executor` for the synchronous pipeline path (context copying
  isn't the only difference — executor choice and worker-count control
  matter for a CPU/IO-bound job), so the fix needs to hold regardless of
  which the server ultimately uses. Deferred to Step 5 rather than decided
  here.
- **A module-level threading.local() instead of structlog's contextvars.**
  Rejected — structlog's `merge_contextvars` processor already reads from
  `contextvars`, which additionally propagates correctly into `asyncio`
  tasks (unlike `threading.local`, which does not follow a coroutine across
  an `await`); reimplementing that plumbing manually would duplicate
  behaviour the dependency already provides.
