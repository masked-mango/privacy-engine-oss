import datetime as dt
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from privacy_engine.manifest import (
    ColumnOutcome,
    RedactionBenchmarkInfo,
    RunManifest,
    write_manifest_atomically,
)
from privacy_engine.policy.schema import Justification
from privacy_engine.transforms.suppress import SuppressionReport
from privacy_engine.validate.models import (
    GateDecision,
    GateOverride,
    RiskLevel,
    ValidationReport,
)


def _justification() -> Justification:
    return Justification(
        article_6_basis="Art. 6(1)(f) legitimate interests",
        article_9_condition="Art. 9(2)(h) health or social care management",
        author="i.ema",
        recorded_on=dt.date(2026, 8, 9),
        note="Agreed with the DPO.",
    )


def _column(
    field_name: str,
    config: dict[str, object] | None = None,
    *,
    justification: Justification | None = None,
) -> ColumnOutcome:
    return ColumnOutcome(
        field_name=field_name,
        categories=["direct_identifier"],
        matched_rules=["some_rule"],
        resolved_by="rule:some_rule",
        justification=justification,
        action="pseudonymise",
        config=config or {"token_length": 16},
        null_count=0,
        quarantined_count=0,
        quarantine_reasons={},
    )


def _manifest(**overrides: object) -> RunManifest:
    defaults: dict[str, object] = dict(
        run_id="00000000-0000-4000-8000-000000000000",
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
        columns=[_column("policy_number")],
        columns_suppressed=["gender"],
        suppression=None,
        validation=ValidationReport(checks=[]),
        composite_score=0.1,
        risk_level=RiskLevel.LOW,
        gate_decision=GateDecision.APPROVE,
        started_at=dt.datetime(2026, 8, 9, 12, 0, 0, tzinfo=dt.UTC),
        finished_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
    )
    defaults.update(overrides)
    return RunManifest(**defaults)  # type: ignore[arg-type]


def test_column_outcome_rejects_a_key_in_config() -> None:
    with pytest.raises(ValidationError, match="key"):
        _column("policy_number", config={"key": b"secret", "token_length": 16})


def test_column_outcome_accepts_a_justification() -> None:
    outcome = _column("diagnosis", justification=_justification())
    assert outcome.justification is not None
    assert outcome.justification.author == "i.ema"


def test_column_outcome_rejects_a_blank_justification_field() -> None:
    # Justification's own validators (policy/schema.py) already reject
    # this at construction -- this asserts ColumnOutcome's belt-and-braces
    # validator catches it too, via model_construct to bypass Justification's
    # own check and isolate ColumnOutcome's.
    blank = Justification.model_construct(
        article_6_basis="Art. 6(1)(f)",
        article_9_condition="  ",
        author="i.ema",
        recorded_on=dt.date(2026, 8, 9),
        note="note",
    )
    with pytest.raises(ValidationError, match="blank"):
        _column("diagnosis", justification=blank)


def test_manifest_rejects_finished_before_started() -> None:
    with pytest.raises(ValidationError, match="finished_at"):
        _manifest(
            started_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
            finished_at=dt.datetime(2026, 8, 9, 12, 0, 0, tzinfo=dt.UTC),
        )


def test_manifest_never_serializes_a_key_value() -> None:
    manifest = _manifest()
    dumped = manifest.model_dump_json()
    assert "key_identifier" in dumped
    assert "PRIVACY_ENGINE_HMAC_KEY__INSURANCE" in dumped  # the env var NAME is fine
    # There is no field for the raw key value at all -- structurally
    # impossible to serialize what was never stored.


def test_manifest_includes_suppression_report_when_present() -> None:
    report = SuppressionReport(
        k=5,
        quasi_ids=["dob_exact"],
        strategy="drop",
        groups_total=10,
        groups_suppressed=2,
        rows_in=100,
        rows_out=95,
        rows_suppressed=5,
        violation_size_histogram={1: 2},
        smallest_violating_group_size=1,
    )
    manifest = _manifest(suppression=report)
    dumped = json.loads(manifest.model_dump_json())
    assert dumped["suppression"]["rows_suppressed"] == 5


def test_manifest_allowlist_fields_default_empty() -> None:
    manifest = _manifest()
    assert manifest.columns_dropped_by_allowlist == []
    assert manifest.allowlist_entries_unmatched == []


def test_manifest_allowlist_fields_round_trip() -> None:
    manifest = _manifest(
        columns_dropped_by_allowlist=["gender"],
        allowlist_entries_unmatched=["typo_field"],
    )
    dumped = json.loads(manifest.model_dump_json())
    assert dumped["columns_dropped_by_allowlist"] == ["gender"]
    assert dumped["allowlist_entries_unmatched"] == ["typo_field"]


def test_write_manifest_atomically_leaves_no_tmp_file(tmp_path: Path) -> None:
    destination = tmp_path / "run.manifest.json"
    write_manifest_atomically(_manifest(), destination=destination)

    assert destination.exists()
    assert not (tmp_path / "run.manifest.json.tmp").exists()

    written = json.loads(destination.read_text())
    assert written["domain_pack"] == "insurance"
    assert written["pipeline_version"] == "5"


def test_write_manifest_atomically_is_valid_json(tmp_path: Path) -> None:
    destination = tmp_path / "run.manifest.json"
    write_manifest_atomically(_manifest(), destination=destination)
    # Round-trips through json.loads without error -- already exercised
    # above, asserted explicitly here as the acceptance criterion.
    json.loads(destination.read_text())


# --- Phase 3: validation/gate fields ----------------------------------------


def test_gate_decision_is_required() -> None:
    """CLAUDE.md section 1 rule 7: no output reaches a sink without a
    validation verdict attached -- enforced by the type itself, so a
    RunManifest cannot be constructed without one."""
    defaults: dict[str, object] = dict(
        run_id="00000000-0000-4000-8000-000000000000",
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
        # gate_decision deliberately omitted
        started_at=dt.datetime(2026, 8, 9, 12, 0, 0, tzinfo=dt.UTC),
        finished_at=dt.datetime(2026, 8, 9, 12, 0, 1, tzinfo=dt.UTC),
    )
    with pytest.raises(ValidationError, match="gate_decision"):
        RunManifest(**defaults)  # type: ignore[arg-type]


def test_blocked_run_manifest_has_no_risk_level_but_a_gate_decision() -> None:
    manifest = _manifest(composite_score=None, risk_level=None, gate_decision=GateDecision.BLOCK)
    assert manifest.risk_level is None
    assert manifest.gate_decision == GateDecision.BLOCK


def test_gate_override_defaults_to_none() -> None:
    manifest = _manifest()
    assert manifest.gate_override is None


def test_gate_override_round_trips() -> None:
    override = GateOverride(
        operator="i.ema",
        reason="urgent release",
        original_decision=GateDecision.HOLD,
        forced_at=dt.datetime(2026, 8, 9, 12, 0, 0, tzinfo=dt.UTC),
    )
    manifest = _manifest(gate_decision=GateDecision.APPROVE, gate_override=override)
    dumped = json.loads(manifest.model_dump_json())
    assert dumped["gate_override"]["operator"] == "i.ema"
    assert dumped["gate_override"]["original_decision"] == "hold"


def test_weights_renormalised_and_checks_not_configured_default_empty() -> None:
    manifest = _manifest()
    assert manifest.weights_renormalised is False
    assert manifest.checks_not_configured == []


def test_direct_identifiers_released_defaults_empty_and_round_trips() -> None:
    manifest = _manifest()
    assert manifest.direct_identifiers_released == []
    manifest = _manifest(direct_identifiers_released=["ssn"])
    assert manifest.direct_identifiers_released == ["ssn"]


def _benchmark_info(**overrides: object) -> RedactionBenchmarkInfo:
    defaults: dict[str, object] = dict(
        model_name="en_core_web_sm",
        model_version="3.8.0",
        threshold=0.5,
        recognizer_set_hash="deadbeef",
        overall_recall=0.95,
    )
    defaults.update(overrides)
    return RedactionBenchmarkInfo(**defaults)  # type: ignore[arg-type]


def test_free_text_fields_default_empty_and_round_trip() -> None:
    manifest = _manifest()
    assert manifest.free_text_columns_released == []
    assert manifest.redaction_benchmarks_consulted == []

    manifest = _manifest(
        free_text_columns_released=["notes"],
        redaction_benchmarks_consulted=[_benchmark_info()],
    )
    assert manifest.free_text_columns_released == ["notes"]
    assert manifest.redaction_benchmarks_consulted[0].model_name == "en_core_web_sm"

    dumped = json.loads(manifest.model_dump_json())
    assert dumped["free_text_columns_released"] == ["notes"]
    assert dumped["redaction_benchmarks_consulted"][0]["recognizer_set_hash"] == "deadbeef"


def test_redaction_benchmark_info_overall_recall_can_be_none() -> None:
    """None only when the corpus had nothing to measure overall recall
    against for this configuration -- still a valid, already-benchmarked
    entry (transforms/redact.py's RedactionMetrics docstring)."""
    info = _benchmark_info(overall_recall=None)
    assert info.overall_recall is None


def test_free_text_columns_released_without_benchmark_consulted_rejected() -> None:
    with pytest.raises(ValidationError, match="free_text_columns_released"):
        _manifest(free_text_columns_released=["notes"], redaction_benchmarks_consulted=[])


def test_benchmark_consulted_without_free_text_columns_released_rejected() -> None:
    with pytest.raises(ValidationError, match="free_text_columns_released"):
        _manifest(
            free_text_columns_released=[],
            redaction_benchmarks_consulted=[_benchmark_info()],
        )
