"""observability/audit.py -- the shared envelope PHASE_6_PLAN.md section 3
requires: one append-only log, one envelope, two event types."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from privacy_engine.observability.audit import (
    AuditEventType,
    DetokenisationAuditEntry,
    DetokenisationPayload,
    RunCompletedAuditEntry,
    RunCompletedPayload,
    write_audit_entry,
)

_NOW = dt.datetime(2026, 8, 18, 12, 0, 0, tzinfo=dt.UTC)


def _run_completed_entry(**overrides: object) -> RunCompletedAuditEntry:
    base: dict[str, object] = dict(
        recorded_at=_NOW,
        run_id="run-abc123",
        operator=None,
        payload=RunCompletedPayload(
            domain_pack="insurance",
            gate_decision="approve",
            risk_level="low",
            input_row_count=10,
            output_row_count=8,
            started_at=_NOW,
            finished_at=_NOW,
        ),
    )
    base.update(overrides)
    return RunCompletedAuditEntry(**base)  # type: ignore[arg-type]


def _detokenisation_entry(**overrides: object) -> DetokenisationAuditEntry:
    base: dict[str, object] = dict(
        recorded_at=_NOW,
        operator="i.ema",
        payload=DetokenisationPayload(
            subject_key_name="subject-abc123", field_name="ssn", ciphertext_count=1
        ),
    )
    base.update(overrides)
    return DetokenisationAuditEntry(**base)  # type: ignore[arg-type]


def test_run_completed_entry_has_the_run_completed_event_type() -> None:
    entry = _run_completed_entry()
    assert entry.event_type == AuditEventType.RUN_COMPLETED


def test_detokenisation_entry_has_the_detokenisation_event_type() -> None:
    entry = _detokenisation_entry()
    assert entry.event_type == AuditEventType.DETOKENISATION


def test_detokenisation_entry_run_id_is_always_none() -> None:
    entry = _detokenisation_entry()
    assert entry.run_id is None


def test_run_completed_and_detokenisation_write_to_the_same_file(tmp_path: Path) -> None:
    """One log, two event types -- the whole point of the shared envelope."""
    destination = tmp_path / "audit.jsonl"
    write_audit_entry(_run_completed_entry(), destination=destination)
    write_audit_entry(_detokenisation_entry(), destination=destination)

    lines = destination.read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["event_type"] == "run_completed"
    assert json.loads(lines[1])["event_type"] == "detokenisation"


def test_writes_are_append_only_not_overwritten(tmp_path: Path) -> None:
    destination = tmp_path / "audit.jsonl"
    write_audit_entry(_run_completed_entry(run_id="run-1"), destination=destination)
    write_audit_entry(_run_completed_entry(run_id="run-2"), destination=destination)

    lines = destination.read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["run_id"] == "run-1"
    assert json.loads(lines[1])["run_id"] == "run-2"


def test_creates_parent_directories(tmp_path: Path) -> None:
    destination = tmp_path / "nested" / "dir" / "audit.jsonl"
    write_audit_entry(_run_completed_entry(), destination=destination)
    assert destination.exists()


def test_run_completed_payload_carries_no_filesystem_path() -> None:
    """A manifest path is deployment topology, not an identifier -- the
    payload references its run only by run_id (module docstring)."""
    fields = RunCompletedPayload.model_fields
    assert "manifest_path" not in fields
    assert "output_path" not in fields


def test_detokenisation_payload_never_carries_a_raw_subject_id_field() -> None:
    fields = DetokenisationPayload.model_fields
    assert "subject_id" not in fields
    assert "subject_key_name" in fields


def test_run_completed_operator_set_only_for_gate_overrides() -> None:
    entry = _run_completed_entry(operator="i.ema")
    assert entry.operator == "i.ema"
    default_entry = _run_completed_entry()
    assert default_entry.operator is None
