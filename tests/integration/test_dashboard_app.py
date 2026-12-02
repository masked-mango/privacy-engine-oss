"""dashboard/app.py, exercised end-to-end via Streamlit's own AppTest
harness (streamlit.testing.v1) -- runs the real script against real
manifests and a real audit log, not a mock of either. Complements the
unit tests on dashboard/settings.py, dashboard/auth.py, and
dashboard/data.py individually: this file proves the wiring between them
actually works when Streamlit executes app.py top to bottom, including
the fail-closed auth gate PHASE_7_PLAN.md section 2.3 requires and the
"never render before authorised" ordering that matters most.

streamlit.config.set_option("server.address", ...) simulates what a real
`streamlit run --server.address <x>` deployment resolves to -- AppTest
runs the script in-process without a real server, so there is no CLI flag
to pass; this is the documented way to control what
st.get_option("server.address") returns for the duration of one test.
Reset to None (Streamlit's own real default) after every test so no test
leaks its address into the next.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from pathlib import Path

import pytest
import streamlit.config as st_config
from streamlit.testing.v1 import AppTest

from privacy_engine.manifest import RunManifest, write_manifest_atomically
from privacy_engine.observability.audit import (
    RunCompletedAuditEntry,
    RunCompletedPayload,
    write_audit_entry,
)
from privacy_engine.validate.models import GateDecision, RiskLevel, ValidationReport

APP_PATH = str(
    Path(__file__).resolve().parents[2] / "src" / "privacy_engine" / "dashboard" / "app.py"
)


def _manifest(
    *, run_id: str, pack: str, decision: GateDecision, started: dt.datetime
) -> RunManifest:
    return RunManifest(
        run_id=run_id,
        domain_pack=pack,
        domain_pack_version=1,
        policy_version=1,
        key_identifier=f"PRIVACY_ENGINE_HMAC_KEY__{pack.upper()}",
        input_source=f"tests/fixtures/golden_{pack}.csv",
        input_row_count=100,
        output_row_count=95,
        reference_date=dt.date(2026, 8, 9),
        sink_format="parquet",
        sink_options={"compression": "snappy"},
        columns=[],
        columns_suppressed=[],
        suppression=None,
        validation=ValidationReport(checks=[]),
        composite_score=0.1,
        risk_level=RiskLevel.LOW,
        gate_decision=decision,
        started_at=started,
        finished_at=started + dt.timedelta(seconds=1),
    )


def _seed_one_run(manifests_root: Path, audit_log_path: Path) -> None:
    manifest = _manifest(
        run_id="run-001",
        pack="insurance",
        decision=GateDecision.APPROVE,
        started=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
    )
    write_manifest_atomically(manifest, destination=manifests_root / "run-001.manifest.json")
    write_audit_entry(
        RunCompletedAuditEntry(
            recorded_at=manifest.finished_at,
            run_id=manifest.run_id,
            operator=None,
            payload=RunCompletedPayload(
                domain_pack=manifest.domain_pack,
                gate_decision=manifest.gate_decision.value,
                risk_level=manifest.risk_level.value if manifest.risk_level else None,
                input_row_count=manifest.input_row_count,
                output_row_count=manifest.output_row_count,
                started_at=manifest.started_at,
                finished_at=manifest.finished_at,
            ),
        ),
        destination=audit_log_path,
    )


def _app_test() -> AppTest:
    """AppTest.run()'s own default_timeout is 3s -- too tight for a script
    that imports streamlit/pandas fresh and does real file I/O (reading
    manifests, the audit log). Passed reliably in a warm local sandbox but
    is exactly the kind of margin that flakes on a colder environment (a
    first CI run, a loaded machine) -- widened once, here, rather than
    trusting every call site to remember its own timeout kwarg."""
    return AppTest.from_file(APP_PATH, default_timeout=15)


@pytest.fixture(autouse=True)
def _reset_server_address() -> Iterator[None]:
    yield
    st_config.set_option("server.address", None)


def test_app_fails_loudly_when_settings_are_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", raising=False)
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", raising=False)

    at = _app_test()
    at.run()

    assert len(at.exception) == 1
    assert "manifests_root" in at.exception[0].value


def test_app_on_localhost_renders_without_any_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    _seed_one_run(manifests_root, audit_log_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(audit_log_path))
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    st_config.set_option("server.address", "127.0.0.1")

    at = _app_test()
    at.run()

    assert not at.exception
    assert at.title[0].value == "Privacy Engine -- Ops Dashboard"
    assert len(at.dataframe) >= 1
    run_history = at.dataframe[0].value
    assert run_history["run_id"].tolist() == ["run-001"]


def test_app_network_exposed_without_a_token_configured_refuses_to_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    _seed_one_run(manifests_root, audit_log_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(audit_log_path))
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    st_config.set_option("server.address", "0.0.0.0")

    at = _app_test()
    at.run()

    assert len(at.exception) == 1
    assert "PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN" in at.exception[0].value
    assert not at.dataframe  # no data rendered on a refusal to start


def test_app_network_exposed_with_a_token_configured_but_none_supplied_shows_unauthorized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    _seed_one_run(manifests_root, audit_log_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(audit_log_path))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", "the-real-token")
    st_config.set_option("server.address", "0.0.0.0")

    at = _app_test()
    at.run()

    assert not at.exception
    assert any("Unauthorized" in e.value for e in at.error)
    assert not at.dataframe  # the boundary that matters: no data before auth


def test_app_network_exposed_with_the_wrong_token_supplied_shows_unauthorized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    _seed_one_run(manifests_root, audit_log_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(audit_log_path))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", "the-real-token")
    st_config.set_option("server.address", "0.0.0.0")

    at = _app_test()
    at.query_params["token"] = "a-wrong-token"
    at.run()

    assert any("Unauthorized" in e.value for e in at.error)
    assert not at.dataframe


def test_app_network_exposed_with_the_correct_token_supplied_renders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    audit_log_path = tmp_path / "audit.jsonl"
    _seed_one_run(manifests_root, audit_log_path)
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(audit_log_path))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", "the-real-token")
    st_config.set_option("server.address", "0.0.0.0")

    at = _app_test()
    at.query_params["token"] = "the-real-token"
    at.run()

    assert not at.exception
    assert at.title[0].value == "Privacy Engine -- Ops Dashboard"
    assert len(at.dataframe) >= 1


def test_app_with_no_scored_runs_shows_a_caption_not_an_empty_chart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """composite_score is None exactly when validate/scorer.py could not
    average anything (manifest.py's own documented case) -- the chart
    section must degrade to a caption, not try to plot nothing."""
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    unscored = RunManifest(
        run_id="run-unscored",
        domain_pack="insurance",
        domain_pack_version=1,
        policy_version=1,
        key_identifier="PRIVACY_ENGINE_HMAC_KEY__INSURANCE",
        input_source="tests/fixtures/golden_insurance.csv",
        input_row_count=100,
        output_row_count=95,
        reference_date=dt.date(2026, 8, 9),
        sink_format="parquet",
        sink_options={"compression": "snappy"},
        columns=[],
        columns_suppressed=[],
        suppression=None,
        validation=ValidationReport(checks=[]),
        composite_score=None,
        risk_level=None,
        gate_decision=GateDecision.APPROVE,
        started_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
        finished_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
    )
    write_manifest_atomically(unscored, destination=manifests_root / "run-unscored.manifest.json")
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    st_config.set_option("server.address", "127.0.0.1")

    at = _app_test()
    at.run()

    assert not at.exception
    assert any("No scored runs" in c.value for c in at.caption)


def test_app_with_no_manifests_yet_shows_an_info_message_not_an_empty_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifests_root = tmp_path / "manifests"
    manifests_root.mkdir()
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT", str(manifests_root))
    monkeypatch.setenv("PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN", raising=False)
    st_config.set_option("server.address", "127.0.0.1")

    at = _app_test()
    at.run()

    assert not at.exception
    assert any("No manifests found" in i.value for i in at.info)
    assert not at.dataframe
