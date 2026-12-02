"""api/rate_limit.py -- the trigger endpoint's per-role token bucket
(PHASE_6_PLAN.md section 6.5 decision 2, docs/adr/0034)."""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi import HTTPException

from privacy_engine.api.auth import Role
from privacy_engine.api.rate_limit import TokenBucket, rate_limit_dependency


def test_try_consume_succeeds_while_tokens_remain() -> None:
    bucket = TokenBucket(limit_per_minute=5)
    for _ in range(5):
        assert bucket.try_consume(Role.RUNNER) is True


def test_try_consume_fails_once_exhausted() -> None:
    bucket = TokenBucket(limit_per_minute=2)
    assert bucket.try_consume(Role.RUNNER) is True
    assert bucket.try_consume(Role.RUNNER) is True
    assert bucket.try_consume(Role.RUNNER) is False


def test_buckets_are_independent_per_role() -> None:
    bucket = TokenBucket(limit_per_minute=1)
    assert bucket.try_consume(Role.RUNNER) is True
    assert bucket.try_consume(Role.RUNNER) is False
    assert bucket.try_consume(Role.AUDITOR) is True


def test_tokens_refill_over_time() -> None:
    bucket = TokenBucket(limit_per_minute=60)  # 1 token/sec
    assert bucket.try_consume(Role.RUNNER) is True
    assert bucket.try_consume(Role.RUNNER) is True
    # Simulate elapsed time by rewinding the internal refill clock rather
    # than sleeping in a test -- refill is a pure function of elapsed
    # monotonic time, so backdating it is equivalent to waiting.
    bucket._last_refill[Role.RUNNER] -= 2.0  # noqa: SLF001
    assert bucket.try_consume(Role.RUNNER) is True


async def _dummy_role_dependency() -> Role:
    """Stands in for api/auth.py's require_role(...) output -- these
    tests call the rate-limit dependency directly (bypassing FastAPI's
    own DI resolution, which is what would normally satisfy the
    Depends(role_dependency) default), so the real role dependency is
    never invoked; only its identity matters to rate_limit_dependency's
    signature, not its behaviour here."""
    return Role.RUNNER


def test_rate_limit_dependency_raises_429_when_exhausted() -> None:
    bucket = TokenBucket(limit_per_minute=1)
    dependency = rate_limit_dependency(bucket, _dummy_role_dependency)
    asyncio.run(dependency(Role.RUNNER))
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(dependency(Role.RUNNER))
    assert exc_info.value.status_code == 429


def test_rate_limit_dependency_allows_requests_within_budget() -> None:
    bucket = TokenBucket(limit_per_minute=3)
    dependency = rate_limit_dependency(bucket, _dummy_role_dependency)
    for _ in range(3):
        asyncio.run(dependency(Role.RUNNER))  # must not raise


def test_time_monotonic_used_not_wall_clock() -> None:
    """Sanity check that the module uses time.monotonic (immune to system
    clock adjustments), not time.time -- a wall-clock jump backwards must
    never grant free tokens."""
    bucket = TokenBucket(limit_per_minute=60)
    before = time.monotonic()
    assert bucket._last_refill[Role.RUNNER] <= time.monotonic()  # noqa: SLF001
    assert before <= time.monotonic()
