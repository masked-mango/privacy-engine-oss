"""End-to-end FastAPI surface tests -- PHASE_6_PLAN.md section 2 / step 5
acceptance criterion: "a run triggered via API, visible in metrics,
traceable in the audit log, recoverable per the runbook -- demonstrated,
not described." Uses FastAPI's TestClient (ASGI in-process, no real
network) against a real create_app() instance wired to tmp_path-backed
domains/jobs/audit-log directories -- no mocking of the engine itself,
only the transport.

Every test uses a domain pack that does NOT route anything to
reversible_encrypt, so these run without a real Vault dependency (the
project's established split: unit/integration tests that would need Vault
live in tests/integration/test_vault_integration.py against a real
dev-mode instance instead)."""

from __future__ import annotations

import time
from pathlib import Path

import polars as pl
import pytest
from fastapi.testclient import TestClient

from privacy_engine.api.app import create_app
from privacy_engine.api.settings import ApiSettings
from privacy_engine.jobs.file_store import FileJobStore

RUNNER_KEY = "runner-key-not-a-secret-and-long-enough"
AUDITOR_KEY = "auditor-key-not-a-secret-and-long-enough"
TEST_HMAC_KEY = "test-key-not-a-secret-and-long-enough"

_BASE_IDENTIFIERS_YAML = "structured_codes: {}\n"

_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: email_exact
    category: direct_identifier
    match_type: exact
    pattern: "email"
    description: "direct identifier"
  - id: dob_exact
    category: quasi_identifier
    match_type: exact
    pattern: "dob"
    description: "quasi identifier"
"""

_POLICY = """
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{action: pseudonymise, config: {token_length: 16}}]
  dob_exact:
    levels: [{action: generalise_age, config: {band_size: 10, max_plausible_age: 120}}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


@pytest.fixture
def domains_root(tmp_path: Path) -> Path:
    root = tmp_path / "domains"
    (root / "_base").mkdir(parents=True)
    (root / "_base" / "identifiers.yaml").write_text(_BASE_IDENTIFIERS_YAML)
    pack_dir = root / "test_pack"
    pack_dir.mkdir()
    (pack_dir / "taxonomy.yaml").write_text(_TAXONOMY)
    (pack_dir / "policy.yaml").write_text(_POLICY)
    return root


@pytest.fixture
def api_settings(tmp_path: Path, domains_root: Path) -> ApiSettings:
    jobs_root = tmp_path / "jobs"
    jobs_root.mkdir()
    return ApiSettings(
        domains_root=domains_root,
        jobs_root=jobs_root,
        audit_log_path=tmp_path / "audit.jsonl",
        rate_limit_requests_per_minute=1000,
    )


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__RUNNER", RUNNER_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__AUDITOR", AUDITOR_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_HMAC_KEY)


def _write_input_csv(tmp_path: Path) -> Path:
    path = tmp_path / "input.csv"
    pl.DataFrame(
        {"email": ["a@example.com", "b@example.com"], "dob": ["1990-01-01", "1985-06-15"]}
    ).write_csv(path)
    return path


def test_health_requires_no_auth(api_settings: ApiSettings, keys: None) -> None:
    app = create_app(api_settings=api_settings)
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_reports_ready_for_a_valid_pack(api_settings: ApiSettings, keys: None) -> None:
    app = create_app(api_settings=api_settings)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"


def test_ready_reports_not_ready_and_503_for_an_empty_domains_root(
    tmp_path: Path, keys: None
) -> None:
    empty_domains_root = tmp_path / "empty_domains"
    empty_domains_root.mkdir()
    jobs_root = tmp_path / "jobs"
    jobs_root.mkdir()
    settings = ApiSettings(
        domains_root=empty_domains_root,
        jobs_root=jobs_root,
        audit_log_path=tmp_path / "audit.jsonl",
    )
    app = create_app(api_settings=settings)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"


def test_metrics_requires_no_auth_and_returns_prometheus_text(
    api_settings: ApiSettings, keys: None
) -> None:
    app = create_app(api_settings=api_settings)
    with TestClient(app) as client:
        response = client.get("/metrics")
    assert response.status_code == 200
    assert "privacy_engine_runs_total" in response.text


def test_trigger_run_without_an_api_key_is_401(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post("/runs", json=body)
    assert response.status_code == 401


def test_trigger_run_with_an_auditor_key_is_403(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post("/runs", json=body, headers={"X-API-Key": AUDITOR_KEY})
    assert response.status_code == 403


def test_trigger_run_with_an_unknown_domain_pack_is_400(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "no_such_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post("/runs", json=body, headers={"X-API-Key": RUNNER_KEY})
    assert response.status_code == 400


def test_trigger_run_sync_wait_returns_the_terminal_status(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post(
            "/runs", json=body, params={"wait": "true"}, headers={"X-API-Key": RUNNER_KEY}
        )
    assert response.status_code == 202
    payload = response.json()
    assert payload["status"] == "succeeded"
    assert payload["gate_decision"] in {"approve", "hold", "block"}
    assert Path(tmp_path / "output.csv").exists()


def test_trigger_run_async_then_poll_status_reaches_succeeded(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        trigger_response = client.post("/runs", json=body, headers={"X-API-Key": RUNNER_KEY})
        assert trigger_response.status_code == 202
        job_id = trigger_response.json()["job_id"]
        assert trigger_response.json()["status"] in {"pending", "running", "succeeded"}

        deadline = time.monotonic() + 10
        status = None
        while time.monotonic() < deadline:
            status_response = client.get(f"/runs/{job_id}", headers={"X-API-Key": RUNNER_KEY})
            assert status_response.status_code == 200
            status = status_response.json()["status"]
            if status == "succeeded":
                break
            time.sleep(0.05)

    assert status == "succeeded"


def test_get_status_for_an_unknown_job_id_is_404(api_settings: ApiSettings, keys: None) -> None:
    app = create_app(api_settings=api_settings)
    with TestClient(app) as client:
        response = client.get("/runs/nonexistent", headers={"X-API-Key": RUNNER_KEY})
    assert response.status_code == 404


def test_detail_endpoint_requires_auditor_role(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        trigger_response = client.post(
            "/runs", json=body, params={"wait": "true"}, headers={"X-API-Key": RUNNER_KEY}
        )
        job_id = trigger_response.json()["job_id"]

        runner_detail = client.get(f"/runs/{job_id}/detail", headers={"X-API-Key": RUNNER_KEY})
        assert runner_detail.status_code == 403

        auditor_detail = client.get(f"/runs/{job_id}/detail", headers={"X-API-Key": AUDITOR_KEY})
    assert auditor_detail.status_code == 200
    payload = auditor_detail.json()
    assert "composite_score" in payload
    assert "input_row_count" in payload
    assert payload["input_row_count"] == 2


def test_trigger_run_that_fails_reports_failed_status_through_the_api(
    api_settings: ApiSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that cannot even start (here: no HMAC key configured for the
    pack, a systemic ConfigurationError) must surface as FAILED through
    the same status endpoint a successful run uses -- not a 500, not a
    hang, not a job stuck reporting RUNNING forever."""
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__RUNNER", RUNNER_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_API_KEY__AUDITOR", AUDITOR_KEY)
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", raising=False)

    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post(
            "/runs", json=body, params={"wait": "true"}, headers={"X-API-Key": RUNNER_KEY}
        )

    assert response.status_code == 202
    payload = response.json()
    assert payload["status"] == "failed"
    assert payload["failure_kind"] == "systemic"
    assert not (tmp_path / "output.csv").exists()


def test_trigger_run_accepts_a_parquet_input(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    input_path = tmp_path / "input.parquet"
    pl.DataFrame(
        {"email": ["a@example.com", "b@example.com"], "dob": ["1990-01-01", "1985-06-15"]}
    ).write_parquet(input_path)

    app = create_app(api_settings=api_settings)
    body = {
        "input_path": str(input_path),
        "input_format": "parquet",
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        response = client.post(
            "/runs", json=body, params={"wait": "true"}, headers={"X-API-Key": RUNNER_KEY}
        )

    assert response.status_code == 202
    assert response.json()["status"] == "succeeded"


def test_rate_limit_returns_429_once_exhausted(
    api_settings: ApiSettings, keys: None, tmp_path: Path
) -> None:
    limited_settings = api_settings.model_copy(update={"rate_limit_requests_per_minute": 1})
    app = create_app(api_settings=limited_settings)
    body = {
        "input_path": str(_write_input_csv(tmp_path)),
        "domain_pack": "test_pack",
        "output_path": str(tmp_path / "output.csv"),
        "sink_format": "csv",
    }
    with TestClient(app) as client:
        first = client.post(
            "/runs", json=body, params={"wait": "true"}, headers={"X-API-Key": RUNNER_KEY}
        )
        second = client.post(
            "/runs",
            json={**body, "output_path": str(tmp_path / "output2.csv")},
            headers={"X-API-Key": RUNNER_KEY},
        )
    assert first.status_code == 202
    assert second.status_code == 429


def test_startup_recovers_a_job_left_running_by_a_prior_process(
    api_settings: ApiSettings, keys: None
) -> None:
    """The exact restart scenario docs/adr/0033 describes, driven through
    the real ASGI lifespan this time -- a job left RUNNING in the store
    before the app even starts must come back as FAILED once the app's
    startup sequence (create_app's lifespan) has run."""
    pre_existing_store = FileJobStore(api_settings.jobs_root)
    pre_existing_store.create(job_id="orphaned-job", domain_pack="test_pack")
    pre_existing_store.mark_running("orphaned-job")

    app = create_app(api_settings=api_settings)
    with TestClient(app) as client:
        response = client.get("/runs/orphaned-job", headers={"X-API-Key": RUNNER_KEY})

    assert response.status_code == 200
    assert response.json()["status"] == "failed"
    assert response.json()["failure_kind"] == "systemic"
