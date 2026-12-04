"""A column no taxonomy rule recognises is removed, and the manifest says why.

Pinned here directly, not only by the golden snapshots: regenerating those after a
regression would accept the new behaviour without anyone noticing.
"""

from __future__ import annotations

import json
from pathlib import Path

import polars as pl
import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
DOMAINS_ROOT = REPO_ROOT / "domains"

UNKNOWN_COLUMN = "zz_vendor_blob"


@pytest.mark.parametrize("sink_format", ["parquet", "csv"])
@pytest.mark.parametrize("domain_pack", ["insurance", "hr"])
def test_unknown_column_is_removed_leaks_nothing_and_records_why(
    domain_pack: str, sink_format: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}", "test-key-not-a-secret")

    sample = pl.read_csv(FIXTURES_DIR / f"golden_{domain_pack}.csv", infer_schema_length=0)
    planted = [f"zzunseen-{i:05d}-qx" for i in range(sample.height)]
    input_path = tmp_path / "export.csv"
    sample.with_columns(pl.Series(UNKNOWN_COLUMN, planted)).write_csv(input_path)

    output_path = tmp_path / f"out.{sink_format}"
    manifest_path = tmp_path / "out.manifest.json"
    audit_path = tmp_path / "audit.jsonl"
    result = CliRunner().invoke(
        app,
        [
            "run",
            "--input-path",
            str(input_path),
            "--domain-pack",
            domain_pack,
            "--domains-root",
            str(DOMAINS_ROOT),
            "--output-path",
            str(output_path),
            "--sink-format",
            sink_format,
            "--manifest-path",
            str(manifest_path),
            "--audit-log-path",
            str(audit_path),
            "--reference-date",
            "2026-08-09",
        ],
    )
    assert result.exit_code == 0, f"run failed with exit code {result.exit_code}"

    # (a) the column is not in the output
    released = (
        pl.read_parquet(output_path)
        if sink_format == "parquet"
        else pl.read_csv(output_path, infer_schema_length=0)
    )
    assert UNKNOWN_COLUMN not in released.columns

    # (b) none of its values appear anywhere that left the engine. Output is
    # searched cell by cell after decoding: a byte search of compressed Parquet
    # would miss almost every value.
    cells = "\n".join(
        "\n".join(str(v) for v in series.drop_nulls().to_list()) for series in released
    )
    manifest_text = manifest_path.read_text()
    searched = {
        "output": cells,
        "manifest": manifest_text,
        "logs": result.output,
        "audit log": audit_path.read_text(),
    }
    manifest = json.loads(manifest_text)
    assert manifest["run_id"] in result.output, "logs were not captured, so (b) would be empty"
    for place, text in searched.items():
        leaked = sum(value in text for value in planted)
        assert leaked == 0, f"{leaked} planted values found in {place}"

    # (c) the manifest says why
    reasons = manifest["columns_suppressed_reasons"]
    assert reasons[UNKNOWN_COLUMN] == "category_fallback:unclassified"
    assert sorted(reasons) == manifest["columns_suppressed"]


def test_a_policy_drop_is_not_reported_as_unclassified() -> None:
    manifest = json.loads(
        (REPO_ROOT / "tests" / "golden" / "expected_run_insurance.manifest.json").read_text()
    )
    reasons = manifest["columns_suppressed_reasons"]
    assert reasons["internal_flag_x9"] == "category_fallback:unclassified"
    assert reasons["gender"] != "category_fallback:unclassified"
