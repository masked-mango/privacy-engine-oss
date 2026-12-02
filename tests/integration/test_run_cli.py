"""Integration coverage for the `run` CLI command itself (cli.py), distinct
from tests/golden (byte-comparison against committed output) and
tests/integration/test_leakage.py (no raw value escapes). This file checks
the command's own contract: both domain packs, both sink formats end to
end, and that a missing required option fails loudly with no output
written.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import polars as pl
import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app
from privacy_engine.observability.metrics import REGISTRY

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
DOMAINS_ROOT = REPO_ROOT / "domains"
TEST_KEY = "test-key-not-a-secret"

runner = CliRunner()


def _invoke_run(**overrides: str) -> tuple[int, str]:
    args = {
        "input-path": str(FIXTURES_DIR / "golden_insurance.csv"),
        "input-format": "csv",
        "domain-pack": "insurance",
        "domains-root": str(DOMAINS_ROOT),
        "sink-format": "parquet",
        "reference-date": "2026-08-09",
    }
    args.update(overrides)
    cli_args = ["run"]
    for key, value in args.items():
        cli_args += [f"--{key}", value]
    result = runner.invoke(app, cli_args)
    return result.exit_code, result.output


def test_run_end_to_end_insurance_parquet(tmp_path: Path) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    output_path = tmp_path / "out.parquet"
    exit_code, output = _invoke_run(**{"output-path": str(output_path)})
    assert exit_code == 0, output
    assert output_path.exists()
    assert (tmp_path / "out.parquet.manifest.json").exists()
    assert "rows: 600 in" in output


def test_run_writes_a_run_completed_audit_entry_when_audit_log_path_set(tmp_path: Path) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    output_path = tmp_path / "out.parquet"
    audit_path = tmp_path / "audit.jsonl"
    exit_code, output = _invoke_run(
        **{"output-path": str(output_path), "audit-log-path": str(audit_path)}
    )
    assert exit_code == 0, output
    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["event_type"] == "run_completed"
    assert entry["payload"]["domain_pack"] == "insurance"


def _metric_value(metric_name: str, **labels: str) -> float:
    for family in REGISTRY.collect():
        for sample in family.samples:
            if sample.name == metric_name and sample.labels == labels:
                return sample.value
    return 0.0


def test_run_records_a_runs_total_metric(tmp_path: Path) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    before = _metric_value(
        "privacy_engine_runs_total", domain_pack="insurance", gate_decision="approve"
    )
    output_path = tmp_path / "out.parquet"
    exit_code, output = _invoke_run(**{"output-path": str(output_path)})
    assert exit_code == 0, output
    after = _metric_value(
        "privacy_engine_runs_total", domain_pack="insurance", gate_decision="approve"
    )
    assert after == before + 1.0


def test_run_records_a_systemic_failure_metric_on_missing_hmac_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", raising=False)
    before = _metric_value(
        "privacy_engine_failures_total", domain_pack="insurance", failure_kind="systemic"
    )
    output_path = tmp_path / "out.parquet"
    exit_code, _ = _invoke_run(**{"output-path": str(output_path)})
    assert exit_code != 0
    after = _metric_value(
        "privacy_engine_failures_total", domain_pack="insurance", failure_kind="systemic"
    )
    assert after == before + 1.0


def test_run_writes_no_audit_entry_when_audit_log_path_unset(tmp_path: Path) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    output_path = tmp_path / "out.parquet"
    exit_code, output = _invoke_run(**{"output-path": str(output_path)})
    assert exit_code == 0, output
    assert not (tmp_path / "audit.jsonl").exists()


def test_run_end_to_end_hr_csv(tmp_path: Path) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__HR"] = TEST_KEY
    output_path = tmp_path / "out.csv"
    exit_code, output = _invoke_run(
        **{
            "domain-pack": "hr",
            "input-path": str(FIXTURES_DIR / "golden_hr.csv"),
            "sink-format": "csv",
            "output-path": str(output_path),
        }
    )
    assert exit_code == 0, output
    assert output_path.exists()
    assert "rows: 24 in" in output


def test_switching_sink_format_is_config_change_only(tmp_path: Path) -> None:
    """Same input, same domain pack: only --sink-format and --output-path
    change. Both must succeed and produce logically equivalent content."""
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    parquet_path = tmp_path / "out.parquet"
    csv_path = tmp_path / "out.csv"

    exit_code_parquet, output_parquet = _invoke_run(
        **{"output-path": str(parquet_path), "sink-format": "parquet"}
    )
    exit_code_csv, output_csv = _invoke_run(**{"output-path": str(csv_path), "sink-format": "csv"})

    assert exit_code_parquet == 0, output_parquet
    assert exit_code_csv == 0, output_csv

    parquet_df = pl.read_parquet(parquet_path)
    csv_df = pl.read_csv(csv_path)
    assert parquet_df.columns == csv_df.columns
    assert parquet_df.height == csv_df.height


def test_missing_hmac_key_fails_loudly_with_no_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", raising=False)
    output_path = tmp_path / "out.parquet"
    exit_code, output = _invoke_run(**{"output-path": str(output_path)})
    assert exit_code != 0
    assert not output_path.exists()
    assert not (tmp_path / "out.parquet.manifest.json").exists()


def test_camel_case_source_is_normalised_via_column_aliases(tmp_path: Path) -> None:
    """The real-world failure mode this feature fixes: a source using a
    different naming convention (camelCase) than the insurance taxonomy's
    exact-match patterns expect. domains/insurance/column_aliases.yaml
    renames the recognized columns before classification, so the run
    succeeds instead of failing with "quasi_id_rules references
    'dob_exact', which matched no field in this dataset"."""
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    camel_case_csv = tmp_path / "camel_case_insurance.csv"
    camel_case_csv.write_text(
        "id,firstName,lastName,email,phoneNumber,birthDate,gender,policyNumber,"
        "premiumAmount,zipCode\n"
        "1,Caroline,Shields,a@example.com,203-951-9148,1991-03-14,female,"
        "gHqZ30iV65sA,2409.77,SW1A1AA\n"
    )
    output_path = tmp_path / "out.parquet"

    exit_code, output = _invoke_run(
        **{"input-path": str(camel_case_csv), "output-path": str(output_path)}
    )

    assert exit_code == 0, output
    assert "columns renamed: 8" in output
    assert "birthDate->date_of_birth" in output
    assert "zipCode->postcode" in output
    assert output_path.exists()


def test_non_standard_date_format_is_quarantined_with_a_readable_message(tmp_path: Path) -> None:
    """A dob value the transform can't parse is quarantined (nulled, not
    anonymized) and counted, per-row -- CLAUDE.md's value-level failure
    semantics. With max-quarantine-rate raised high enough to tolerate it,
    the run succeeds and prints a plain-language reason instead of a raw
    reason code or a percentage-only abort message."""
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    csv_path = tmp_path / "non_standard_dob.csv"
    # 5 rows, all with an unparseable dob: every value nulls into the SAME
    # quasi-id group (size 5), which meets the insurance pack's default
    # k=5 for suppress_rare, so these rows survive that stage too and the
    # quarantine message itself is what's under test here.
    rows = "\n".join(
        f"{i},user{i}@example.com,Sat Oct 27 2001 21:01:48 GMT+0000" for i in range(1, 6)
    )
    csv_path.write_text(f"row_id,email,date_of_birth\n{rows}\n")
    output_path = tmp_path / "out.parquet"

    exit_code, output = _invoke_run(
        **{
            "input-path": str(csv_path),
            "output-path": str(output_path),
            "max-quarantine-rate": "1.0",
        }
    )

    assert exit_code == 0, output
    assert "rows: 5 in -> 5 out" in output
    assert (
        "date_of_birth: 5 row(s) not transformed -- value is not in the expected date format"
        in output
    )
    assert output_path.exists()


def test_missing_output_path_is_a_clear_error() -> None:
    result = runner.invoke(
        app,
        [
            "run",
            "--input-path",
            str(FIXTURES_DIR / "golden_insurance.csv"),
            "--input-format",
            "csv",
            "--domain-pack",
            "insurance",
            "--domains-root",
            str(DOMAINS_ROOT),
        ],
    )
    assert result.exit_code != 0
    assert "output-path" in result.output


# --- Phase 3: journalist_risk estimator prints in the CLI summary ----------


def _write_journalist_risk_pack(domains_root: Path) -> None:
    """A minimal synthetic pack with journalist_risk enabled and a
    declared population_size -- none of the three real packs enable it
    (docs/adr/0018), so this is the only way to exercise the estimator's
    dual-surface printing (PHASE_3_PLAN.md section 9.2, addition 3) end
    to end through the real CLI."""
    base_dir = domains_root / "_base"
    base_dir.mkdir(parents=True, exist_ok=True)
    (base_dir / "identifiers.yaml").write_text("structured_codes: {}\n")
    pack_dir = domains_root / "journo_pack"
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "taxonomy.yaml").write_text(
        """
version: 1
domain: journo_pack
rules:
  - id: dob_exact
    category: quasi_identifier
    match_type: exact
    pattern: "dob"
    description: "quasi identifier"
"""
    )
    (pack_dir / "policy.yaml").write_text(
        """
version: 1
domain: journo_pack
rules:
  dob_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  population_size: 4200000
  checks:
    journalist_risk: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.9
    high: 0.95
    critical: 0.99
"""
    )


def test_journalist_risk_estimator_assumptions_appear_in_json_manifest_and_cli_summary(
    tmp_path: Path,
) -> None:
    os.environ["PRIVACY_ENGINE_HMAC_KEY__JOURNO_PACK"] = TEST_KEY
    domains_root = tmp_path / "domains"
    _write_journalist_risk_pack(domains_root)
    csv_path = tmp_path / "input.csv"
    pl.DataFrame({"dob": [f"199{i % 10}-01-01" for i in range(20)]}).write_csv(csv_path)
    output_path = tmp_path / "out.parquet"
    manifest_path = tmp_path / "out.manifest.json"

    result = runner.invoke(
        app,
        [
            "run",
            "--input-path",
            str(csv_path),
            "--input-format",
            "csv",
            "--domain-pack",
            "journo_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(output_path),
            "--manifest-path",
            str(manifest_path),
            "--reference-date",
            "2026-08-09",
        ],
    )
    assert result.exit_code == 0, result.output

    # Surface 1: the readable CLI summary.
    assert "estimator: uniform_sampling_fraction" in result.output
    assert "Simple random sample from a population of 4,200,000." in result.output

    # Surface 2: the JSON manifest.
    manifest = json.loads(manifest_path.read_text())
    journalist_check = next(
        c for c in manifest["validation"]["checks"] if c["name"] == "journalist_risk"
    )
    assert journalist_check["estimator"]["estimator"] == "uniform_sampling_fraction"
    assert (
        "Simple random sample from a population of 4,200,000."
        in journalist_check["estimator"]["assumptions"]
    )


# --- Phase 3: decision 14, against insurance's REAL ssn_exact config -------


def test_real_insurance_ssn_exact_is_recorded_not_scored(tmp_path: Path) -> None:
    """PHASE_3_PLAN.md section 9.2 (decision 14): run against insurance's
    real, confirmed ssn_exact -> passthrough decision (domains/insurance/
    policy.yaml), not a synthetic pack, so this breaks if that decision
    is ever quietly reversed. Asserts BOTH that a released direct
    identifier is recorded, and that it plays no part in the composite
    score (recorded, never scored)."""
    os.environ["PRIVACY_ENGINE_HMAC_KEY__INSURANCE"] = TEST_KEY
    base_csv = pl.read_csv(FIXTURES_DIR / "golden_insurance.csv")

    with_ssn = base_csv.with_columns(
        pl.Series("ssn", [f"{100 + i:03d}-45-6789" for i in range(base_csv.height)])
    )
    with_ssn_path = tmp_path / "with_ssn.csv"
    with_ssn.write_csv(with_ssn_path)

    without_ssn_path = tmp_path / "without_ssn.csv"
    base_csv.write_csv(without_ssn_path)

    output_with = tmp_path / "with.parquet"
    manifest_with = tmp_path / "with.manifest.json"
    exit_with, _ = _invoke_run(
        **{
            "input-path": str(with_ssn_path),
            "output-path": str(output_with),
            "manifest-path": str(manifest_with),
        }
    )
    output_without = tmp_path / "without.parquet"
    manifest_without = tmp_path / "without.manifest.json"
    exit_without, _ = _invoke_run(
        **{
            "input-path": str(without_ssn_path),
            "output-path": str(output_without),
            "manifest-path": str(manifest_without),
        }
    )

    assert exit_with == 0
    assert exit_without == 0

    with_manifest = json.loads(manifest_with.read_text())
    without_manifest = json.loads(manifest_without.read_text())

    assert with_manifest["direct_identifiers_released"] == ["ssn"]
    assert without_manifest["direct_identifiers_released"] == []
    # Recorded, never scored -- the composite must be identical either way.
    assert with_manifest["composite_score"] == without_manifest["composite_score"]
