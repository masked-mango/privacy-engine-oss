"""End-to-end golden-file test for the Phase 1 `run` pipeline.

Byte-comparison on the data file (the literal golden-file test, CLAUDE.md
section 11); structural-equality-minus-volatile-fields on the manifest
(run_id, started_at, finished_at legitimately differ per run; input_source
embeds an absolute checkout path that legitimately differs per machine).
A second run must reproduce both exactly.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import polars as pl
import pytest

from privacy_engine.core.models import Field
from privacy_engine.core.types import Sink
from privacy_engine.io.sinks.parquet import ParquetSink
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.orchestrator import run_pipeline

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
GOLDEN_DIR = REPO_ROOT / "tests" / "golden"
DOMAINS_ROOT = REPO_ROOT / "domains"

REFERENCE_DATE = dt.date(2026, 8, 9)
TEST_KEY = "test-key-not-a-secret"

_VOLATILE_MANIFEST_FIELDS = {"run_id", "started_at", "finished_at", "input_source"}


def _run(
    domain_pack: str, input_csv: Path, output_path: Path, manifest_path: Path
) -> dict[str, Any]:
    os.environ[f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}"] = TEST_KEY

    def sink_factory(fields: list[Field]) -> Sink:
        return ParquetSink(output_path, schema=fields)

    run_pipeline(
        source=CsvSource(input_csv),
        domain_pack=domain_pack,
        domains_root=DOMAINS_ROOT,
        sink_factory=sink_factory,
        sink_format="parquet",
        sink_options={"compression": "snappy"},
        manifest_destination=manifest_path,
        reference_date=REFERENCE_DATE,
    )
    return json.loads(manifest_path.read_text())


def _strip_volatile(manifest: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in manifest.items() if k not in _VOLATILE_MANIFEST_FIELDS}


def _content_hash_of_sorted_rows(path: Path) -> str:
    """A content hash of sorted logical rows, independent of the file's
    bytes -- CLAUDE.md section 11: "when the byte test fails, this tells
    you within seconds whether the data changed or only the file header
    did." """
    df = pl.read_parquet(path)
    sorted_df = df.sort(df.columns)
    return hashlib.sha256(str(sorted_df.rows()).encode("utf-8")).hexdigest()


@pytest.mark.parametrize(
    "domain_pack,input_csv,expected_parquet,expected_manifest",
    [
        (
            "insurance",
            FIXTURES_DIR / "golden_insurance.csv",
            GOLDEN_DIR / "expected_run_insurance.parquet",
            GOLDEN_DIR / "expected_run_insurance.manifest.json",
        ),
        (
            "hr",
            FIXTURES_DIR / "golden_hr.csv",
            GOLDEN_DIR / "expected_run_hr.parquet",
            GOLDEN_DIR / "expected_run_hr.manifest.json",
        ),
        (
            "healthcare",
            FIXTURES_DIR / "golden_healthcare.csv",
            GOLDEN_DIR / "expected_run_healthcare.parquet",
            GOLDEN_DIR / "expected_run_healthcare.manifest.json",
        ),
    ],
    ids=["insurance", "hr", "healthcare"],
)
def test_run_matches_committed_golden_output(
    domain_pack: str,
    input_csv: Path,
    expected_parquet: Path,
    expected_manifest: Path,
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "out.parquet"
    manifest_path = tmp_path / "out.manifest.json"

    actual_manifest = _run(domain_pack, input_csv, output_path, manifest_path)
    expected_manifest_content = json.loads(expected_manifest.read_text())

    # 2. Structural equality of the manifest, minus volatile fields.
    assert _strip_volatile(actual_manifest) == _strip_volatile(expected_manifest_content)

    if expected_manifest_content["gate_decision"] != "approve":
        # A HELD/BLOCKED run (healthcare's golden pack, deliberately --
        # PHASE_3_PLAN.md decision 6/section 9.3) writes no data file at
        # all (docs/adr/0019). The manifest comparison above is the whole
        # golden-file test for this pack; there is no parquet to compare.
        assert not output_path.exists()
        assert not expected_parquet.exists()
        return

    # 1. Literal byte-for-byte comparison of the data file.
    assert output_path.read_bytes() == expected_parquet.read_bytes()

    # 3. Content hash of sorted logical rows -- a second, independent
    #    signal so a byte-test failure can be diagnosed in seconds.
    assert _content_hash_of_sorted_rows(output_path) == _content_hash_of_sorted_rows(
        expected_parquet
    )


@pytest.mark.parametrize(
    "domain_pack,input_csv",
    [
        ("insurance", FIXTURES_DIR / "golden_insurance.csv"),
        ("hr", FIXTURES_DIR / "golden_hr.csv"),
        ("healthcare", FIXTURES_DIR / "golden_healthcare.csv"),
    ],
    ids=["insurance", "hr", "healthcare"],
)
def test_second_run_is_byte_identical(domain_pack: str, input_csv: Path, tmp_path: Path) -> None:
    output_a = tmp_path / "a.parquet"
    manifest_a = tmp_path / "a.manifest.json"
    output_b = tmp_path / "b.parquet"
    manifest_b = tmp_path / "b.manifest.json"

    result_a = _run(domain_pack, input_csv, output_a, manifest_a)
    result_b = _run(domain_pack, input_csv, output_b, manifest_b)

    assert _strip_volatile(result_a) == _strip_volatile(result_b)

    if result_a["gate_decision"] != "approve":
        # HELD/BLOCKED: no data file on either run -- the manifest
        # equality above is the whole "reproduces byte-identically" claim
        # for this pack (there are no bytes to compare).
        assert not output_a.exists()
        assert not output_b.exists()
        return

    assert output_a.read_bytes() == output_b.read_bytes()
    assert _content_hash_of_sorted_rows(output_a) == _content_hash_of_sorted_rows(output_b)


def test_hr_composite_score_unchanged_by_adding_a_free_text_column(tmp_path: Path) -> None:
    """PHASE_4_PLAN.md section 0.3/9 item 2: adding notes (free_text,
    routed to redact_free_text) to HR must not move its composite score
    -- free text is not a quasi-identifier, so Phase 3's QI measurement
    surface is unchanged by definition (QI discovery comes from
    classification provenance). The frozen value below is HR's pre-
    Phase-4 composite score (PHASE_4_PLAN.md section 1's table: hr
    approve, low, 0.058) -- if this test ever fails, the new column has
    been misclassified as a quasi-identifier, or the QI derivation has a
    bug; it is never a legitimate reason to update the frozen number."""
    output_path = tmp_path / "out.parquet"
    manifest_path = tmp_path / "out.manifest.json"
    manifest = _run("hr", FIXTURES_DIR / "golden_hr.csv", output_path, manifest_path)

    assert manifest["gate_decision"] == "approve"
    assert manifest["free_text_columns_released"] == ["notes"]
    assert manifest["composite_score"] == pytest.approx(0.058181818181818196)
