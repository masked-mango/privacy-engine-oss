"""api/settings.py's ApiSettings and resolve_api_settings()."""

from __future__ import annotations

from pathlib import Path

import pytest

from privacy_engine.api.settings import ApiSettings, resolve_api_settings
from privacy_engine.core.errors import ConfigurationError


def _valid_kwargs(tmp_path: Path) -> dict[str, Path]:
    jobs_root = tmp_path / "jobs"
    jobs_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    return {"jobs_root": jobs_root, "audit_log_path": audit_log_path}


def test_constructs_with_valid_paths(tmp_path: Path) -> None:
    settings = ApiSettings(**_valid_kwargs(tmp_path))
    assert settings.jobs_root.is_dir()
    assert settings.rate_limit_requests_per_minute == 60
    assert settings.max_quarantine_rate == 0.5


def test_rejects_a_jobs_root_that_does_not_exist(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="jobs_root"):
        ApiSettings(jobs_root=tmp_path / "missing", audit_log_path=tmp_path / "audit.jsonl")


def test_rejects_a_domains_root_that_does_not_exist(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="domains_root"):
        ApiSettings(domains_root=tmp_path / "missing", **_valid_kwargs(tmp_path))


def test_rejects_an_audit_log_path_whose_parent_is_missing(tmp_path: Path) -> None:
    kwargs = _valid_kwargs(tmp_path)
    kwargs["audit_log_path"] = tmp_path / "no-such-dir" / "audit.jsonl"
    with pytest.raises(ValueError, match="audit_log_path"):
        ApiSettings(**kwargs)


def test_rejects_a_non_positive_rate_limit(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="rate_limit_requests_per_minute"):
        ApiSettings(rate_limit_requests_per_minute=0, **_valid_kwargs(tmp_path))


def test_rejects_an_out_of_range_max_quarantine_rate(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_quarantine_rate"):
        ApiSettings(max_quarantine_rate=1.5, **_valid_kwargs(tmp_path))


def test_resolve_api_settings_reads_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kwargs = _valid_kwargs(tmp_path)
    monkeypatch.setenv("PRIVACY_ENGINE_API_JOBS_ROOT", str(kwargs["jobs_root"]))
    monkeypatch.setenv("PRIVACY_ENGINE_API_AUDIT_LOG_PATH", str(kwargs["audit_log_path"]))
    monkeypatch.setenv("PRIVACY_ENGINE_API_RATE_LIMIT_REQUESTS_PER_MINUTE", "120")

    settings = resolve_api_settings()

    assert settings.jobs_root == kwargs["jobs_root"]
    assert settings.rate_limit_requests_per_minute == 120


def test_resolve_api_settings_raises_configuration_error_when_required_fields_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_API_JOBS_ROOT", raising=False)
    monkeypatch.delenv("PRIVACY_ENGINE_API_AUDIT_LOG_PATH", raising=False)
    with pytest.raises(ConfigurationError):
        resolve_api_settings()
