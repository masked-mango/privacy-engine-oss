"""In-process rate limiting for the trigger endpoint --
PHASE_6_PLAN.md section 6.5 decision 2, resolved: "in-process is
per-instance and near-useless behind a load balancer; at the ingress is
correct but outside the codebase. If in-process, the runbook must say
what it does and does not protect."

This IS in-process, and the limitation is stated here rather than only in
the runbook: a token bucket held in one process's memory sees only that
process's requests. Behind N replicas, the effective ceiling is N times
`limit_per_minute`, and a restart resets every bucket to full. This is an
abuse dampener for a single instance -- catches one misbehaving caller
hammering one process -- not a security control against distributed
abuse, which belongs at the ingress/load balancer and is out of scope for
this codebase (PHASE_6_PLAN.md section 6.5 decision 2's own framing).

Applied only to POST /runs (api/app.py) -- the one endpoint that spends
real resources per call by starting a pipeline run. Health, readiness,
and status reads are cheap and unlimited.

No new dependency: a token bucket keyed by the caller's resolved role
(api/auth.py) is under 40 lines and avoids pulling in a library
(slowapi, etc.) to solve a problem this small (CLAUDE.md section 7:
justify a new dependency).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Awaitable, Callable

from fastapi import Depends, HTTPException

from privacy_engine.api.auth import Role


class TokenBucket:
    """One bucket per Role, refilled continuously at
    `limit_per_minute / 60` tokens per second, capacity capped at
    `limit_per_minute`. Thread-safe: FastAPI may run sync dependencies in
    a thread pool, and this bucket is shared across every request the
    process handles."""

    def __init__(self, *, limit_per_minute: int) -> None:
        self._limit = limit_per_minute
        self._refill_rate = limit_per_minute / 60.0
        self._lock = threading.Lock()
        self._tokens: dict[Role, float] = dict.fromkeys(Role, float(limit_per_minute))
        self._last_refill: dict[Role, float] = dict.fromkeys(Role, time.monotonic())

    def try_consume(self, role: Role) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill[role]
            self._last_refill[role] = now
            self._tokens[role] = min(self._limit, self._tokens[role] + elapsed * self._refill_rate)
            if self._tokens[role] < 1.0:
                return False
            self._tokens[role] -= 1.0
            return True


def rate_limit_dependency(
    bucket: TokenBucket, role_dependency: Callable[..., Awaitable[Role]]
) -> Callable[[Role], Awaitable[None]]:
    """Builds a FastAPI dependency that consumes one token from the
    caller's role bucket, raising 429 when exhausted. `role_dependency`
    must be the SAME require_role(...)-produced callable the route
    itself depends on for authorisation -- FastAPI deduplicates a
    dependency by callable identity within one request, so passing the
    identical object means the API key is only ever checked once per
    request, not twice (once for authz, once again here)."""

    async def _dependency(role: Role = Depends(role_dependency)) -> None:
        if not bucket.try_consume(role):
            raise HTTPException(status_code=429, detail="rate limit exceeded")

    return _dependency
