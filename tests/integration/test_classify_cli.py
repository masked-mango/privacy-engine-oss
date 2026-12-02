import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app
from privacy_engine.io.sources.csv import CsvSource

REPO_ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()


def test_classify_insurance_csv_exits_zero_and_reports_every_field() -> None:
    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(REPO_ROOT / "tests" / "fixtures" / "golden_insurance.csv"),
            "--input-format",
            "csv",
            "--domain-pack",
            "insurance",
            "--domains-root",
            str(REPO_ROOT / "domains"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "fields classified: 16" in result.output
    assert "policy_number" in result.output
    assert "direct_identifier" in result.output
    assert "internal_flag_x9" in result.output
    assert "unclassified" in result.output
    assert "WARNING: 1 field(s) unclassified" in result.output


def test_classify_hr_csv_uses_same_command_zero_code_changes() -> None:
    """The same CLI command, only --domain-pack and --input-path differ --
    proves the domain-agnosticism claim at the CLI layer too."""
    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(REPO_ROOT / "tests" / "fixtures" / "golden_hr.csv"),
            "--input-format",
            "csv",
            "--domain-pack",
            "hr",
            "--domains-root",
            str(REPO_ROOT / "domains"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "fields classified: 5" in result.output
    assert "employee_id" in result.output


def test_classify_json_output_is_valid_and_matches_field_count() -> None:
    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(REPO_ROOT / "tests" / "fixtures" / "golden_insurance.parquet"),
            "--input-format",
            "parquet",
            "--domain-pack",
            "insurance",
            "--domains-root",
            str(REPO_ROOT / "domains"),
            "--output-format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["domain_pack"] == "insurance"
    assert len(payload["classifications"]) == 16
    assert payload["summary"]["unclassified"] == 1


def test_classify_missing_domain_pack_exits_nonzero_with_error() -> None:
    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(REPO_ROOT / "tests" / "fixtures" / "golden_insurance.csv"),
            "--input-format",
            "csv",
            "--domain-pack",
            "does_not_exist",
            "--domains-root",
            str(REPO_ROOT / "domains"),
        ],
    )
    assert result.exit_code != 0
    assert "error" in result.output.lower()


def test_classify_never_materializes_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    """The classify command must only call Source.read_schema() -- never
    .read()/.collect() -- proving classification stays cheap regardless of
    dataset size (see core/types.py's Source docstring)."""

    def _fail_if_called(self: CsvSource) -> None:
        raise AssertionError("classify must not call Source.read()")

    monkeypatch.setattr(CsvSource, "read", _fail_if_called)

    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(REPO_ROOT / "tests" / "fixtures" / "golden_insurance.csv"),
            "--input-format",
            "csv",
            "--domain-pack",
            "insurance",
            "--domains-root",
            str(REPO_ROOT / "domains"),
        ],
    )
    assert result.exit_code == 0, result.output
