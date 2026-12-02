"""Structured logging configuration.

Every line carries run_id, bound for the duration of one run via
bound_run_id() below -- never a raw sensitive value: log field names,
counts, and reason codes, never data (CLAUDE.md rule 1, section 10).

**Not "bound once at CLI entry" any more.** That was true when this
codebase only ever ran one pipeline per process and exited (PHASE_6_PLAN.md
section 1.2 flagged this exact docstring as the kind of stale-comment-
becomes-wrong-fact this project has already cleaned up three times).
Under any reused-worker execution model -- a thread pool, a long-lived
server process handling many requests -- a plain bind with no matching
unbind LEAKS: if one call binds run_id and returns without unbinding, a
later, unrelated call scheduled onto the same OS thread inherits it until
it rebinds. This is a real risk specifically because `loop.run_in_executor`
(the mechanism a synchronous, CPU/IO-bound pipeline needs to run off an
asyncio event loop) shares a thread pool across unrelated calls with no
automatic context isolation between them -- unlike `asyncio.to_thread`,
which copies the current context into the worker thread. See
bound_run_id()'s own docstring for the fix and section 6.4's related rule
for metric labels.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager

import structlog


def configure_logging(log_level: str = "INFO") -> None:
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", stream=sys.stderr, level=level)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )


@contextmanager
def bound_run_id(run_id: str) -> Iterator[None]:
    """The only way run_id may reach a log line in this codebase --
    never a bare `structlog.contextvars.bind_contextvars()` with no
    matching unbind, and never a raw keyword scattered across call sites.
    Binds run_id for every structlog call made anywhere inside this
    block, including from a nested function or a different module, and
    RESTORES whatever was bound before on exit -- success or exception
    alike (`structlog.contextvars.bound_contextvars`'s own guarantee).
    That restore-on-exit behaviour, not thread-local isolation alone, is
    what prevents the leak this module's own docstring describes: a
    call that raises still exits its `with` block and still restores the
    prior (usually unbound) state before the thread becomes free for a
    later, unrelated call to reuse. Verified under real thread-pool reuse
    by tests/unit/test_observability_logging.py, not assumed.
    """
    with structlog.contextvars.bound_contextvars(run_id=run_id):
        yield
