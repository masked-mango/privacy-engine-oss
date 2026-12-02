"""API-key authentication and role-based authorisation --
PHASE_6_PLAN.md section 2.3: "authenticated AND authorised from the first
commit... at least two roles from day one."

Two roles, deliberately not overlapping in capability, not merely in
name:

- RUNNER can trigger a run and read its basic status. Cannot see risk
  detail or gate-override identity.
- AUDITOR can read basic status and risk/override detail. Cannot trigger
  a run.

A leaked RUNNER key cannot read risk detail; a leaked AUDITOR key cannot
start new runs -- real blast-radius separation, not two names for one
privilege set (the failure mode "retrofitting roles later" -- the brief's
own phrase -- would otherwise produce).

Keys are resolved once at startup (api/keys.py's resolve_api_key(), the
same env-only, fail-loudly-if-absent discipline config/keys.py already
established for HMAC keys) and compared with hmac.compare_digest --
CLAUDE.md section 10: "constant-time comparison for any token or key
material." A key is never logged, and never appears in an exception
message -- only the role name and a boolean match outcome do.
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Awaitable, Callable
from enum import Enum

from fastapi import Header, HTTPException

from privacy_engine.core.errors import ConfigurationError

_ENV_PREFIX = "PRIVACY_ENGINE_API_KEY__"


class Role(str, Enum):
    RUNNER = "runner"
    AUDITOR = "auditor"


def _api_key_env_var(role: Role) -> str:
    return f"{_ENV_PREFIX}{role.value.upper()}"


def resolve_api_key(role: Role) -> str:
    """Fails loudly at startup if absent -- a server that cannot
    authenticate a role must not start claiming to serve it. Raises
    ConfigurationError naming the ENV VAR NAME, never the key value."""
    env_var = _api_key_env_var(role)
    key = os.environ.get(env_var)
    if not key:
        raise ConfigurationError(
            key=env_var, reason=f"required API key for role {role.value!r} is not set"
        )
    return key


def resolve_all_api_keys() -> dict[Role, str]:
    """Resolves every role's key once at startup, and confirms no two
    roles share a key -- a shared key would silently collapse the two
    roles' authorisation boundaries into one, exactly the retrofitted-
    roles failure the brief warns against, just reached by
    misconfiguration instead of by design."""
    keys = {role: resolve_api_key(role) for role in Role}
    if len(set(keys.values())) != len(keys):
        raise ConfigurationError(
            key="<api keys>", reason="two roles must not share the same API key"
        )
    return keys


def resolve_role_from_api_key(api_key: str, *, configured_keys: dict[Role, str]) -> Role | None:
    """Constant-time comparison against every configured key -- never a
    short-circuiting `==`, and never returns early on the first match
    check to avoid leaking which role's key comparison ran, however
    marginal that timing signal would be. Returns None (never raises) for
    an unrecognised key; the caller decides how to respond to "not
    authenticated."""
    matched: Role | None = None
    for role, configured_key in configured_keys.items():
        if hmac.compare_digest(api_key, configured_key):
            matched = role
    return matched


def require_role(
    *allowed: Role, configured_keys: dict[Role, str]
) -> Callable[[str | None], Awaitable[Role]]:
    """Builds a FastAPI dependency admitting only the given roles.
    Distinguishes authentication (401 -- the key matches no configured
    role at all) from authorisation (403 -- the key is valid, but for a
    role not in `allowed`), the correct HTTP semantics for "who are you"
    versus "you may not do that."."""

    async def _dependency(x_api_key: str | None = Header(default=None)) -> Role:
        if x_api_key is None:
            raise HTTPException(status_code=401, detail="missing X-API-Key header")
        role = resolve_role_from_api_key(x_api_key, configured_keys=configured_keys)
        if role is None:
            raise HTTPException(status_code=401, detail="invalid API key")
        if role not in allowed:
            raise HTTPException(
                status_code=403, detail="insufficient privileges for this operation"
            )
        return role

    return _dependency
