"""Proves a database source is a genuinely usable Source for the real
pipeline, not merely a class satisfying the Protocol in isolation --
drives `privacy-engine classify` and `privacy-engine run` with
`--input-format database` against a real SQLite database, through the
actual CLI (PHASE_7_PLAN.md section 3, docs/adr/0040)."""

from __future__ import annotations

from pathlib import Path

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from privacy_engine.cli import app

runner = CliRunner()

_CONNECTION_NAME = "pipeline_test_db"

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

_DATABASE_SOURCE_YAML = f"""
database: {_CONNECTION_NAME}
table: subjects
columns: [subject_id, email, dob]
ordering_key: [subject_id]
"""


@pytest.fixture
def domains_root(tmp_path: Path) -> Path:
    root = tmp_path / "domains"
    (root / "_base").mkdir(parents=True)
    (root / "_base" / "identifiers.yaml").write_text("structured_codes: {}\n")
    pack_dir = root / "test_pack"
    pack_dir.mkdir()
    (pack_dir / "taxonomy.yaml").write_text(_TAXONOMY)
    (pack_dir / "policy.yaml").write_text(_POLICY)
    return root


@pytest.fixture
def database_source_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "subjects.db"
    engine = sa.create_engine(f"sqlite:///{db_path}")
    metadata = sa.MetaData()
    table = sa.Table(
        "subjects",
        metadata,
        sa.Column("subject_id", sa.Integer),
        sa.Column("email", sa.String),
        sa.Column("dob", sa.String),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            sa.insert(table),
            [
                {"subject_id": 1, "email": "a@example.com", "dob": "1990-01-01"},
                {"subject_id": 2, "email": "b@example.com", "dob": "1985-06-15"},
            ],
        )
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )

    source_file = tmp_path / "subjects_source.yaml"
    source_file.write_text(_DATABASE_SOURCE_YAML)
    return source_file


def test_classify_reads_schema_from_a_database_source(
    domains_root: Path, database_source_file: Path
) -> None:
    result = runner.invoke(
        app,
        [
            "classify",
            "--input-path",
            str(database_source_file),
            "--input-format",
            "database",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "subject_id" in result.output
    assert "email" in result.output
    assert "dob" in result.output


def test_run_processes_a_database_source_end_to_end(
    domains_root: Path, database_source_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", "test-key-not-a-secret-db-source")
    output_path = tmp_path / "out.csv"

    result = runner.invoke(
        app,
        [
            "run",
            "--input-path",
            str(database_source_file),
            "--input-format",
            "database",
            "--domain-pack",
            "test_pack",
            "--domains-root",
            str(domains_root),
            "--output-path",
            str(output_path),
            "--sink-format",
            "csv",
            "--reference-date",
            "2026-08-20",
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()

    import polars as pl

    df = pl.read_csv(output_path)
    assert df.height == 2
    assert "email" in df.columns
    # pseudonymise never leaves the raw email in the output.
    assert "a@example.com" not in df["email"].to_list()
