"""dashboard/auth.py's fail-closed access gate (PHASE_7_PLAN.md section 2.3)."""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import ConfigurationError
from privacy_engine.dashboard.auth import (
    require_auth_if_network_exposed,
    resolve_dashboard_auth_token,
    token_is_valid,
)


@pytest.mark.parametrize("address", ["127.0.0.1", "localhost", "::1"])
def test_explicit_localhost_addresses_require_no_auth(
    address: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    assert require_auth_if_network_exposed(address) is None


def test_unset_server_address_is_treated_as_network_exposed_not_localhost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirmed empirically: Streamlit's own server.address default is
    None, and None means "listen on all interfaces," not localhost. An
    unset address must require auth exactly like an explicit 0.0.0.0 --
    this is the fail-closed direction the whole module exists for."""
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    with pytest.raises(ConfigurationError, match="PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN"):
        require_auth_if_network_exposed(None)


def test_network_exposed_without_a_token_configured_refuses_to_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    with pytest.raises(ConfigurationError, match="PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN"):
        require_auth_if_network_exposed("0.0.0.0")


def test_network_exposed_with_a_token_configured_returns_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", "a-real-token-not-this-one")
    assert require_auth_if_network_exposed("0.0.0.0") == "a-real-token-not-this-one"


def test_resolve_dashboard_auth_token_returns_none_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    assert resolve_dashboard_auth_token() is None


def test_resolve_dashboard_auth_token_returns_the_configured_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", "shh")
    assert resolve_dashboard_auth_token() == "shh"


def test_token_is_valid_accepts_a_matching_token() -> None:
    assert token_is_valid("shh", required_token="shh") is True


def test_token_is_valid_rejects_a_mismatched_token() -> None:
    assert token_is_valid("wrong", required_token="shh") is False


def test_token_is_valid_rejects_no_token_supplied() -> None:
    assert token_is_valid(None, required_token="shh") is False
