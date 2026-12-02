"""cli.py's `generate-synthetic` command -- a thin wrapper over
synth/generator.py (PHASE_7_PLAN.md section 1, docs/adr/0039)."""

from __future__ import annotations

from pathlib import Path

import polars as pl
from typer.testing import CliRunner

from privacy_engine.cli import app

runner = CliRunner()

_FIXTURES_YAML = """
version: 1
locale: en_GB
row_count: 5
seed: 42
fields:
  first_name:
    provider: first_name
  age:
    provider: random_int
    params:
      min: 18
      max: 90
"""


def _write_fixtures_yaml(domains_root: Path, pack: str) -> None:
    pack_dir = domains_root / pack
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "fixtures.yaml").write_text(_FIXTURES_YAML)


def test_generate_synthetic_writes_a_csv(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    _write_fixtures_yaml(domains_root, "test_pack")
    output_path = tmp_path / "out.csv"

    result = runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "wrote" in result.output
    df = pl.read_csv(output_path)
    assert df.height == 5
    assert set(df.columns) == {"first_name", "age"}


def test_generate_synthetic_writes_parquet(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    _write_fixtures_yaml(domains_root, "test_pack")
    output_path = tmp_path / "out.parquet"

    result = runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(output_path),
            "--output-format",
            "parquet",
        ],
    )

    assert result.exit_code == 0, result.output
    df = pl.read_parquet(output_path)
    assert df.height == 5


def test_generate_synthetic_row_count_override(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    _write_fixtures_yaml(domains_root, "test_pack")
    output_path = tmp_path / "out.csv"

    result = runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(output_path),
            "--row-count",
            "50",
        ],
    )

    assert result.exit_code == 0, result.output
    df = pl.read_csv(output_path)
    assert df.height == 50


def test_generate_synthetic_seed_override_changes_output(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    _write_fixtures_yaml(domains_root, "test_pack")

    out_a = tmp_path / "a.csv"
    out_b = tmp_path / "b.csv"
    runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(out_a),
            "--seed",
            "1",
        ],
    )
    runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(out_b),
            "--seed",
            "2",
        ],
    )

    assert pl.read_csv(out_a).to_dicts() != pl.read_csv(out_b).to_dicts()


def test_generate_synthetic_missing_fixtures_yaml_fails_closed(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    (domains_root / "test_pack").mkdir(parents=True)

    result = runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(tmp_path / "out.csv"),
        ],
    )

    assert result.exit_code == 1
    assert "error:" in result.output
    assert not (tmp_path / "out.csv").exists()


def test_generate_synthetic_rejects_an_invalid_output_format(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    _write_fixtures_yaml(domains_root, "test_pack")

    result = runner.invoke(
        app,
        [
            "generate-synthetic",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(tmp_path / "out.csv"),
            "--output-format",
            "xml",
        ],
    )

    assert result.exit_code == 1
    assert "must be 'csv' or 'parquet'" in result.output
