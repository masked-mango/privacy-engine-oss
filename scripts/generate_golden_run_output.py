"""Generates the golden RUN output (transformed data + manifest) for both
domain packs, used by tests/golden/test_golden_run.py's byte-comparison.

Distinct from Phase 0's scripts/generate_golden_dataset.py, which generates
the golden *input* fixtures (tests/fixtures/golden_insurance.csv etc.) --
this script runs the actual Phase 1 pipeline over those inputs and commits
the *output*.

Uses the same fake test key CLAUDE.md section 11 specifies
(b"test-key-not-a-secret") and a fixed reference_date (2026-08-09, matching
TRANSFORM_COVERAGE.md's own worked examples) so the output is exactly
reproducible -- run this script again and the data file bytes and the
manifest (modulo run_id/started_at/finished_at) must be identical.

Run standalone: `python scripts/generate_golden_run_output.py`
"""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

from privacy_engine.core.models import Field
from privacy_engine.core.types import Sink
from privacy_engine.io.sinks.parquet import ParquetSink
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.orchestrator import run_pipeline

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
GOLDEN_DIR = REPO_ROOT / "tests" / "golden"
DOMAINS_ROOT = REPO_ROOT / "domains"

REFERENCE_DATE = dt.date(2026, 8, 9)
TEST_KEY = "test-key-not-a-secret"  # CLAUDE.md section 11's standard fake key


def _run(domain_pack: str, input_csv: Path, output_parquet: Path, manifest_path: Path) -> None:
    os.environ[f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}"] = TEST_KEY

    def sink_factory(fields: list[Field]) -> Sink:
        return ParquetSink(output_parquet, schema=fields)

    manifest = run_pipeline(
        # Repo-relative, so no local checkout path is recorded in the manifest.
        source=CsvSource(input_csv.relative_to(REPO_ROOT)),
        domain_pack=domain_pack,
        domains_root=DOMAINS_ROOT,
        sink_factory=sink_factory,
        sink_format="parquet",
        sink_options={"compression": "snappy"},
        manifest_destination=manifest_path,
        reference_date=REFERENCE_DATE,
    )
    print(
        f"wrote {output_parquet} and {manifest_path} "
        f"({manifest.input_row_count} in -> {manifest.output_row_count} out)"
    )


def main() -> None:
    os.chdir(REPO_ROOT)
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    _run(
        "insurance",
        FIXTURES_DIR / "golden_insurance.csv",
        GOLDEN_DIR / "expected_run_insurance.parquet",
        GOLDEN_DIR / "expected_run_insurance.manifest.json",
    )
    _run(
        "hr",
        FIXTURES_DIR / "golden_hr.csv",
        GOLDEN_DIR / "expected_run_hr.parquet",
        GOLDEN_DIR / "expected_run_hr.manifest.json",
    )
    _run(
        "healthcare",
        FIXTURES_DIR / "golden_healthcare.csv",
        GOLDEN_DIR / "expected_run_healthcare.parquet",
        GOLDEN_DIR / "expected_run_healthcare.manifest.json",
    )


if __name__ == "__main__":
    main()
