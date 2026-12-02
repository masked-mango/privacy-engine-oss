"""observability/logging.py's bound_run_id -- PHASE_6_PLAN.md section 1.2's
concurrency requirement, verified under real thread-pool reuse, not
assumed. Python's contextvars are already thread-local, so naive
concurrent execution on DIFFERENT threads was never actually at risk --
the real failure mode is SEQUENTIAL reuse of the same OS thread (exactly
what `loop.run_in_executor` does): a call that binds run_id and returns
without unbinding leaves it bound for whatever unrelated call the
executor schedules onto that same thread next. These tests reproduce that
shape directly with a single-worker ThreadPoolExecutor, which guarantees
every submitted callable runs on the literal same OS thread in sequence.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
import structlog

from privacy_engine.observability.logging import bound_run_id, configure_logging


@pytest.fixture(autouse=True)
def _restore_real_logging_config() -> Iterator[None]:
    """Every test in this file calls structlog.configure() directly to
    install an in-memory capture processor -- structlog.configure() is a
    process-wide mutation with no automatic per-test reset, so leaving it
    in place would leak this file's test-only configuration into whatever
    test runs next in the same pytest session. Restores the real
    configure_logging() setup afterward, success or failure alike.
    Deliberately NOT structlog.testing.capture_logs(): it strips
    merge_contextvars from the processor chain entirely, so it cannot see
    a bound run_id at all -- verified empirically before choosing this
    file's own hand-rolled capture instead."""
    yield
    configure_logging()


def _capturing_logger() -> tuple[Callable[[], None], list[dict[str, object]]]:
    """Configures structlog with an in-memory capture processor (no
    real stdout/stderr I/O) and returns (get_logger_fn, captured_events).
    A lock guards the shared list since these tests deliberately exercise
    multiple threads."""
    captured: list[dict[str, object]] = []
    lock = threading.Lock()

    def _capture(
        logger: object, method_name: str, event_dict: dict[str, object]
    ) -> dict[str, object]:
        with lock:
            captured.append(dict(event_dict))
        return event_dict

    structlog.configure(
        processors=[structlog.contextvars.merge_contextvars, _capture],
        wrapper_class=structlog.make_filtering_bound_logger(0),
        logger_factory=structlog.ReturnLoggerFactory(),
        cache_logger_on_first_use=False,
    )
    return structlog.get_logger, captured


def test_bound_run_id_attaches_run_id_to_every_log_line_inside_the_block() -> None:
    get_logger, captured = _capturing_logger()
    log = get_logger()

    with bound_run_id("run-abc"):
        log.info("first")
        log.info("second")

    assert [e["run_id"] for e in captured] == ["run-abc", "run-abc"]


def test_bound_run_id_does_not_leak_after_the_block_exits() -> None:
    get_logger, captured = _capturing_logger()
    log = get_logger()

    with bound_run_id("run-abc"):
        log.info("inside")
    log.info("outside")

    assert captured[0]["run_id"] == "run-abc"
    assert "run_id" not in captured[1]


def test_bound_run_id_does_not_leak_across_sequential_reuse_of_the_same_os_thread() -> None:
    """The exact risk PHASE_6_PLAN.md section 1.2 describes:
    loop.run_in_executor shares a thread pool across unrelated calls with
    no automatic context isolation between them. A single-worker executor
    guarantees both tasks below run on the literal same OS thread, one
    after the other -- if bound_run_id leaked, the second (unbound) task
    would inherit the first task's run_id."""
    get_logger, captured = _capturing_logger()
    log = get_logger()

    def task_with_binding(run_id: str) -> None:
        with bound_run_id(run_id):
            log.info("bound_task")

    def task_without_binding() -> None:
        log.info("unbound_task")

    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(task_with_binding, "run-A").result()
        executor.submit(task_without_binding).result()

    bound_event = next(e for e in captured if e["event"] == "bound_task")
    unbound_event = next(e for e in captured if e["event"] == "unbound_task")
    assert bound_event["run_id"] == "run-A"
    assert "run_id" not in unbound_event


def test_bound_run_id_isolates_many_concurrent_runs_across_a_reused_thread_pool() -> None:
    """Fires N runs across a pool smaller than N (forcing real thread
    reuse), each logging several times -- every captured line must carry
    exactly its own run's run_id, never another run's, regardless of
    which OS thread happened to execute it or in what order."""
    get_logger, captured = _capturing_logger()
    log = get_logger()

    def do_run(run_id: str) -> None:
        with bound_run_id(run_id):
            for i in range(10):
                log.info("mid_run", seq=i, expected_run_id=run_id)

    run_ids = [str(uuid.uuid4()) for _ in range(12)]
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(do_run, run_ids))

    assert len(captured) == 120
    for event in captured:
        assert event["run_id"] == event["expected_run_id"]


def test_bound_run_id_restores_prior_binding_on_exception() -> None:
    get_logger, captured = _capturing_logger()
    log = get_logger()

    with bound_run_id("outer"):
        try:
            with bound_run_id("inner"):
                log.info("inner_event")
                raise ValueError("boom")
        except ValueError:
            pass
        log.info("outer_event_after_exception")

    assert captured[0]["run_id"] == "inner"
    assert captured[1]["run_id"] == "outer"
