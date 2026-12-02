"""dashboard/settings.py's DashboardSettings and resolve_dashboard_settings()."""

from __future__ import annotations

from pathlib import Path

import pytest

from privacy_engine.core.errors import ConfigurationError
from privacy_engine.dashboard.settings import DashboardSettings, resolve_dashboard_settings


def _valid_kwargs(tmp_path: Path) -> dict[str, Path]:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    return {"manifests_root": manifests_root, "audit_log_path": audit_log_path}


def test_constructs_with_valid_paths(tmp_path: Path) -> None:
    settings = DashboardSettings(**_valid_kwargs(tmp_path))
    assert settings.manifests_root.is_dir()


def test_rejects_a_manifests_root_that_does_not_exist(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="manifests_root"):
        DashboardSettings(
            manifests_root=tmp_path / "missing", audit_log_path=tmp_path / "audit.jsonl"
        )


def test_rejects_an_audit_log_path_whose_parent_is_missing(tmp_path: Path) -> None:
    kwargs = _valid_kwargs(tmp_path)
    kwargs["audit_log_path"] = tmp_path / "no-such-dir" / "audit.jsonl"
    with pytest.raises(ValueError, match="audit_log_path"):
        DashboardSettings(**kwargs)


def test_has_no_output_input_or_quarantine_path_field() -> None:
    """The structural half of PHASE_7_PLAN.md section 2.2 -- not just
    unset, but literally absent from the model, so the dashboard cannot
    construct such a path even by accident."""
    assert "output_path" not in DashboardSettings.model_fields
    assert "input_path" not in DashboardSettings.model_fields
    assert "quarantine_path" not in DashboardSettings.model_fields


def test_resolve_dashboard_settings_reads_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kwargs = _valid_kwargs(tmp_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(kwargs["manifests_root"]))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(kwargs["audit_log_path"]))

    settings = resolve_dashboard_settings()

    assert settings.manifests_root == kwargs["manifests_root"]


def test_resolve_dashboard_settings_raises_configuration_error_when_required_fields_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", raising=False)
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", raising=False)
    with pytest.raises(ConfigurationError):
        resolve_dashboard_settings()
