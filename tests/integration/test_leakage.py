"""The RELEASE GUARANTEE scan (post-write) -- CLAUDE.md section 11, and
PHASE_4_PLAN.md section 7/decision 3's naming for it: run the pipeline
over the golden dataset, then search the captured logs, the manifest, and
every decoded cell of the output for every planted raw value. Any hit
fails the build. Added in Phase 1, expected to stay green forever.

The output is decoded before it is searched. Searching the bytes of a
compressed Parquet file misses almost every value, so such a scan passes
while data leaks.

Distinct from tests/integration/test_redaction_quality.py's REDACTION-
QUALITY scan (pre-gate) -- see that file's module docstring for the full
comparison. In one line: this scan asserts nothing planted reached
anything that actually left the engine (the written artefact, manifest,
or logs); it says nothing about redaction recall, and a healthcare-style
BLOCKED run passing this scan is not a release assurance -- there was no
release, only a clean manifest/log check for a run that wrote no data
file.

Only columns that actually get transformed or suppressed are checked --
row_id and currency_code are legitimate passthrough columns, and their
values are SUPPOSED to appear verbatim in the output, so checking them
would be a false-positive generator, not a real leakage test.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import polars as pl
import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
DOMAINS_ROOT = REPO_ROOT / "domains"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import generate_golden_dataset as generator  # noqa: E402

# A note template with no placeholder holds nothing to redact, so it is meant
# to come through unchanged. Read from the generator so the two cannot drift.
_NOTES_WITH_NOTHING_TO_REDACT = frozenset(
    template
    for template in generator._ADJUSTER_NOTE_TEMPLATES + generator._HR_NOTE_TEMPLATES
    if "{" not in template
)

TEST_KEY = "test-key-not-a-secret"

# Columns that are transformed (pseudonymise/generalise_*) or suppressed --
# their RAW values must never appear anywhere in the pipeline's output.
#
# healthcare is deliberately ABSENT here (PHASE_4_PLAN.md section 7/9 item
# 3: "the post-write scan does not [run on healthcare]") -- its golden
# pack blocks at the gate (PHASE_3_PLAN.md decision 6/section 9.3), so it
# writes no data file, and this scan is scoped to approving packs only.
# Blocked-run manifest/log hygiene is exercised instead by
# test_redaction_quality.py's pre-gate scan, which explicitly includes
# healthcare -- never conflate the two (decision 3).
#
# Deliberately EXCLUDED per pack: fields routed to `passthrough` as an
# explicit product decision (not automatically identifiers; useful
# downstream as-is) -- their raw values are SUPPOSED to appear verbatim in
# the output, so checking them would be a false-positive leak report
# against a deliberate policy, not a real leakage signal. Insurance:
# salary/premium/currency_code/row_id. HR has no passthrough-routed field
# among its four columns -- all four are checked.
_CHECKED_COLUMNS_BY_PACK: dict[str, list[str]] = {
    "insurance": [
        "policy_number",
        "claim_id",
        "first_name",
        "last_name",
        "Email",
        "phone_number",
        "date_of_birth",
        "postcode",
        "gender",
        "occupation",
        "adjuster_notes",
        "internal_flag_x9",
    ],
    "hr": [
        "employee_id",
        "date_of_birth",
        "salary",
        "department",
    ],
}


_MIN_CHECKED_VALUE_LENGTH = 4
"""Values shorter than this are excluded: a 1-3 character value (e.g.
internal_flag_x9's 'A'/'B'/'C') will trivially appear as a substring
somewhere in a hex token or JSON structure by pure chance, which is a
false-positive generator, not a real leakage signal -- the same class of
issue already hit (and fixed the same way) in
tests/property/test_pseudonymise_properties.py and Phase 0's
tests/unit/test_models.py Record-repr property test."""


def _planted_raw_values(domain_pack: str, golden_csv: Path) -> list[str]:
    # Every column as text, so values are searched for exactly as supplied.
    df = pl.read_csv(golden_csv, infer_schema_length=0)
    values: list[str] = []
    for column in _CHECKED_COLUMNS_BY_PACK[domain_pack]:
        for v in df[column].drop_nulls().unique().to_list():
            text = str(v)
            if len(text) >= _MIN_CHECKED_VALUE_LENGTH and text not in _NOTES_WITH_NOTHING_TO_REDACT:
                values.append(text)
    return values


def _released_text(output_path: Path) -> str:
    """Column names and every decoded cell of a released Parquet file."""
    released = pl.read_parquet(output_path)
    cells = [str(v) for series in released for v in series.drop_nulls().to_list()]
    return "\n".join(released.columns + cells)


def test_the_scan_can_see_a_value_inside_compressed_parquet(tmp_path: Path) -> None:
    """Guards the scan itself: if it cannot find a value that is certainly
    there, a pass from it means nothing."""
    planted = [f"planted.person{i:04d}@example.invalid" for i in range(600)]
    path = tmp_path / "leaky.parquet"
    pl.DataFrame({"Email": planted}).write_parquet(path, compression="snappy")

    text = _released_text(path)

    assert all(value in text for value in planted)


@pytest.mark.parametrize(
    "domain_pack,golden_csv",
    [
        ("insurance", FIXTURES_DIR / "golden_insurance.csv"),
        ("hr", FIXTURES_DIR / "golden_hr.csv"),
    ],
    ids=["insurance", "hr"],
)
def test_release_guarantee_scan_no_planted_raw_value_leaks_into_output_manifest_or_logs(
    domain_pack: str, golden_csv: Path, tmp_path: Path
) -> None:
    os.environ[f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}"] = TEST_KEY
    output_path = tmp_path / "out.parquet"
    manifest_path = tmp_path / "out.manifest.json"

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "run",
            "--input-path",
            str(golden_csv),
            "--input-format",
            "csv",
            "--domain-pack",
            domain_pack,
            "--domains-root",
            str(DOMAINS_ROOT),
            "--output-path",
            str(output_path),
            "--sink-format",
            "parquet",
            "--manifest-path",
            str(manifest_path),
            "--reference-date",
            "2026-08-09",
        ],
    )
    # Both remaining packs approve at the gate (PHASE_3_PLAN.md section
    # 1's table) -- this scan is scoped to approving packs only (decision
    # 3), so a non-zero exit here is a real failure, not an expected
    # blocked-run outcome.
    assert result.exit_code == 0, result.output

    captured_logs = result.output
    manifest_text = manifest_path.read_text()
    output_text = _released_text(output_path)
    assert json.loads(manifest_text)["run_id"] in captured_logs, "logs were not captured"

    planted_values = _planted_raw_values(domain_pack, golden_csv)
    assert planted_values, "sanity check: the golden dataset must actually have planted values"

    leaks: list[str] = []
    for value in planted_values:
        if value in captured_logs:
            leaks.append(f"logs: {value!r}")
        if value in manifest_text:
            leaks.append(f"manifest: {value!r}")
        if value in output_text:
            leaks.append(f"output file: {value!r}")

    assert not leaks, "planted raw value(s) leaked:\n" + "\n".join(leaks)
