"""api/auth.py -- API key resolution, role resolution, and the
require_role FastAPI dependency (PHASE_6_PLAN.md section 2.3,
docs/adr/0034)."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import HTTPException

from privacy_engine.api.auth import (
    Role,
    require_role,
    resolve_all_api_keys,
    resolve_api_key,
    resolve_role_from_api_key,
)
from privacy_engine.core.errors import ConfigurationError

RUNNER_KEY = "runner-key-not-a-secret-and-long-enough"
AUDITOR_KEY = "auditor-key-not-a-secret-and-long-enough"


def _set_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__RUNNER", RUNNER_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__AUDITOR", AUDITOR_KEY)


def test_resolve_api_key_raises_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_API_KEY__RUNNER", raising=False)
    with pytest.raises(ConfigurationError):
        resolve_api_key(Role.RUNNER)


def test_resolve_api_key_returns_the_configured_value(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_keys(monkeypatch)
    assert resolve_api_key(Role.RUNNER) == RUNNER_KEY


def test_resolve_all_api_keys_rejects_shared_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__RUNNER", "same-key-not-a-secret-long-enough")
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__AUDITOR", "same-key-not-a-secret-long-enough")
    with pytest.raises(ConfigurationError, match="must not share"):
        resolve_all_api_keys()


def test_resolve_all_api_keys_succeeds_with_distinct_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_keys(monkeypatch)
    keys = resolve_all_api_keys()
    assert keys == {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}


def test_resolve_role_from_api_key_matches_the_right_role() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    assert resolve_role_from_api_key(RUNNER_KEY, configured_keys=configured) is Role.RUNNER
    assert resolve_role_from_api_key(AUDITOR_KEY, configured_keys=configured) is Role.AUDITOR


def test_resolve_role_from_api_key_returns_none_for_an_unknown_key() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    assert resolve_role_from_api_key("not-a-real-key", configured_keys=configured) is None


def test_require_role_admits_a_matching_role() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    dependency = require_role(Role.RUNNER, configured_keys=configured)
    role = asyncio.run(dependency(RUNNER_KEY))
    assert role is Role.RUNNER


def test_require_role_admits_any_of_several_allowed_roles() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    dependency = require_role(Role.RUNNER, Role.AUDITOR, configured_keys=configured)
    assert asyncio.run(dependency(RUNNER_KEY)) is Role.RUNNER
    assert asyncio.run(dependency(AUDITOR_KEY)) is Role.AUDITOR


def test_require_role_rejects_a_missing_header_with_401() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    dependency = require_role(Role.RUNNER, configured_keys=configured)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(dependency(None))
    assert exc_info.value.status_code == 401


def test_require_role_rejects_an_unknown_key_with_401() -> None:
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    dependency = require_role(Role.RUNNER, configured_keys=configured)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(dependency("not-a-real-key"))
    assert exc_info.value.status_code == 401


def test_require_role_rejects_the_wrong_role_with_403() -> None:
    """The security-relevant case: AUDITOR's own valid key must not admit
    a RUNNER-only dependency -- authenticated, but not authorised."""
    configured = {Role.RUNNER: RUNNER_KEY, Role.AUDITOR: AUDITOR_KEY}
    dependency = require_role(Role.RUNNER, configured_keys=configured)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(dependency(AUDITOR_KEY))
    assert exc_info.value.status_code == 403
