"""dashboard/data.py's list_manifests() and read_audit_entries() -- the
only place the dashboard package touches disk."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from privacy_engine.dashboard.data import list_manifests, read_audit_entries
from privacy_engine.manifest import RunManifest, write_manifest_atomically
from privacy_engine.observability.audit import (
    AuditEventType,
    DetokenisationAuditEntry,
    DetokenisationPayload,
    RunCompletedAuditEntry,
    RunCompletedPayload,
    write_audit_entry,
)
from privacy_engine.validate.models import GateDecision, RiskLevel, ValidationReport


def _manifest(*, run_id: str, started_at: dt.datetime) -> RunManifest:
    return RunManifest(
        run_id=run_id,
        domain_pack="insurance",
        domain_pack_version=1,
        policy_version=1,
        key_identifier="PRIVACY_ENGINE_HMAC_KEY__INSURANCE",
        input_source="tests/fixtures/golden_insurance.csv",
        input_row_count=100,
        output_row_count=95,
        reference_date=dt.date(2026, 8, 9),
        sink_format="parquet",
        sink_options={"compression": "snappy"},
        columns=[],
        columns_suppressed=[],
        suppression=None,
        validation=ValidationReport(checks=[]),
        composite_score=0.1,
        risk_level=RiskLevel.LOW,
        gate_decision=GateDecision.APPROVE,
        started_at=started_at,
        finished_at=started_at + dt.timedelta(seconds=1),
    )


def test_list_manifests_reads_every_manifest_file(tmp_path: Path) -> None:
    write_manifest_atomically(
        _manifest(run_id="run-a", started_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC)),
        destination=tmp_path / "run-a.manifest.json",
    )
    write_manifest_atomically(
        _manifest(run_id="run-b", started_at=dt.datetime(2026, 8, 9, 13, 0, tzinfo=dt.UTC)),
        destination=tmp_path / "run-b.manifest.json",
    )

    manifests = list_manifests(tmp_path)

    assert [m.run_id for m in manifests] == ["run-a", "run-b"]


def test_list_manifests_sorted_by_started_at_not_filename(tmp_path: Path) -> None:
    """The later-started run is named to sort first alphabetically -- if
    this passed by filename order instead of started_at, that would be a
    bug this test exists to catch."""
    write_manifest_atomically(
        _manifest(run_id="later", started_at=dt.datetime(2026, 8, 9, 14, 0, tzinfo=dt.UTC)),
        destination=tmp_path / "aaa.manifest.json",
    )
    write_manifest_atomically(
        _manifest(run_id="earlier", started_at=dt.datetime(2026, 8, 9, 10, 0, tzinfo=dt.UTC)),
        destination=tmp_path / "zzz.manifest.json",
    )

    manifests = list_manifests(tmp_path)

    assert [m.run_id for m in manifests] == ["earlier", "later"]


def test_list_manifests_empty_directory_returns_empty_list(tmp_path: Path) -> None:
    assert list_manifests(tmp_path) == []


def test_list_manifests_ignores_non_manifest_files(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("not a manifest")
    assert list_manifests(tmp_path) == []


def test_list_manifests_raises_on_a_malformed_manifest_file(tmp_path: Path) -> None:
    """A malformed manifest aborts listing rather than being silently
    skipped -- an operator must never believe they are seeing every run
    when one was quietly dropped."""
    (tmp_path / "broken.manifest.json").write_text("not valid json")
    with pytest.raises(Exception):  # noqa: B017 -- pydantic's own parse error
        list_manifests(tmp_path)


def test_read_audit_entries_missing_file_returns_empty_list(tmp_path: Path) -> None:
    assert read_audit_entries(tmp_path / "does-not-exist.jsonl") == []


def test_read_audit_entries_parses_every_line_in_file_order(tmp_path: Path) -> None:
    destination = tmp_path / "audit.jsonl"
    write_audit_entry(
        RunCompletedAuditEntry(
            recorded_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
            run_id="run-a",
            operator=None,
            payload=RunCompletedPayload(
                domain_pack="insurance",
                gate_decision="approve",
                risk_level="low",
                input_row_count=100,
                output_row_count=95,
                started_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
                finished_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
            ),
        ),
        destination=destination,
    )
    write_audit_entry(
        DetokenisationAuditEntry(
            recorded_at=dt.datetime(2026, 8, 9, 13, 0, tzinfo=dt.UTC),
            operator="i.ema",
            payload=DetokenisationPayload(
                subject_key_name="subject-key-abc", field_name="ssn", ciphertext_count=1
            ),
        ),
        destination=destination,
    )

    entries = read_audit_entries(destination)

    assert [e.event_type for e in entries] == [
        AuditEventType.RUN_COMPLETED,
        AuditEventType.DETOKENISATION,
    ]
    assert entries[0].run_id == "run-a"
    assert entries[1].operator == "i.ema"


def test_read_audit_entries_skips_blank_lines(tmp_path: Path) -> None:
    destination = tmp_path / "audit.jsonl"
    write_audit_entry(
        RunCompletedAuditEntry(
            recorded_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
            run_id="run-a",
            operator=None,
            payload=RunCompletedPayload(
                domain_pack="insurance",
                gate_decision="approve",
                risk_level="low",
                input_row_count=100,
                output_row_count=95,
                started_at=dt.datetime(2026, 8, 9, 12, 0, tzinfo=dt.UTC),
                finished_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
            ),
        ),
        destination=destination,
    )
    with destination.open("a") as f:
        f.write("\n")

    entries = read_audit_entries(destination)

    assert len(entries) == 1
