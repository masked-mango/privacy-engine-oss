"""The india_customer example pack, end to end on fabricated data."""

from __future__ import annotations

import json
from pathlib import Path

import polars as pl
import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app

REPO_ROOT = Path(__file__).resolve().parents[2]
PACK = "india_customer"
TEST_KEY = "test-key-not-a-secret-and-long-enough"
_IDENTIFIERS = ["full_name", "aadhaar_number", "pan_number", "mobile_number", "email"]


def _invoke(*args: str) -> str:
    result = CliRunner().invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return result.output


def test_pack_releases_no_planted_identifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INDIA_CUSTOMER", TEST_KEY)
    domains = str(REPO_ROOT / "domains")
    input_path = tmp_path / "in.csv"
    output_path = tmp_path / "out.csv"
    _invoke(
        "generate-synthetic", "--domain-pack", PACK, "--domains-root", domains,
        "--output-path", str(input_path),
    )  # fmt: skip
    log = _invoke(
        "run", "--input-path", str(input_path), "--domain-pack", PACK,
        "--domains-root", domains, "--output-path", str(output_path),
        "--sink-format", "csv", "--reference-date", "2026-12-02",
        "--redaction-benchmarks-path",
        str(REPO_ROOT / "tests" / "fixtures" / "redaction_benchmarks.json"),
    )  # fmt: skip

    source = pl.read_csv(input_path, infer_schema=False)
    # Fabricated identifiers must stay in shapes that cannot belong to anyone.
    assert source["aadhaar_number"].str.contains(r"^1\d{11}$").all()
    assert source["pan_number"].str.contains(r"^[A-Z]{3}X[A-Z]\d{4}[A-Z]$").all()
    assert source["mobile_number"].str.contains(r"^5\d{9}$").all()

    manifest_text = Path(f"{output_path}.manifest.json").read_text()
    manifest = json.loads(manifest_text)
    assert manifest["gate_decision"] == "approve"
    assert manifest["direct_identifiers_released"] == []
    assert not any(c["quarantined_count"] for c in manifest["columns"])

    released = pl.read_csv(output_path, infer_schema=False)
    assert released.height > 0
    assert "aadhaar_number" not in released.columns
    assert "email" not in released.columns
    assert released["pin_code"].str.contains(r"^[1-9]\d{2}$").all()

    everything = output_path.read_text() + manifest_text + log
    for column in _IDENTIFIERS:
        leaked = sum(1 for value in source[column].to_list() if value in everything)
        assert leaked == 0, f"{leaked} raw {column} value(s) found"
