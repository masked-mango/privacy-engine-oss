"""observability/metrics.py -- record_run_outcome, record_failure,
failure_kind_for (PHASE_6_PLAN.md section 4). Mechanical label-safety
enforcement lives in tests/architecture/test_metric_label_allowlist.py;
this file tests recording BEHAVIOUR.

Every test uses its own unique domain_pack label value -- REGISTRY's
Counters/Histograms are module-level singletons accumulating state for
the whole test session, so asserting on a fresh, test-specific label
combination (never touched by any other test) is what keeps these tests
independent of execution order, rather than asserting on a shared total.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from privacy_engine.core.errors import (
    ConfigurationError,
    QuarantineRateExceededError,
    VaultConnectionError,
)
from privacy_engine.manifest import ColumnOutcome, RunManifest
from privacy_engine.observability.metrics import (
    REGISTRY,
    failure_kind_for,
    record_failure,
    record_run_outcome,
)
from privacy_engine.transforms.suppress import SuppressionReport
from privacy_engine.validate.models import GateDecision, RiskLevel

_NOW = dt.datetime(2026, 8, 18, 12, 0, 0, tzinfo=dt.UTC)


def _pack() -> str:
    return f"test-pack-{uuid.uuid4().hex[:8]}"


def _metric_value(metric_name: str, **labels: str) -> float | None:
    for family in REGISTRY.collect():
        for sample in family.samples:
            if sample.name == metric_name and sample.labels == labels:
                return sample.value
    return None


def _manifest(domain_pack: str, **overrides: object) -> RunManifest:
    base: dict[str, object] = dict(
        run_id=str(uuid.uuid4()),
        domain_pack=domain_pack,
        domain_pack_version=1,
        policy_version=1,
        key_identifier=f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}",
        input_source="test.csv",
        input_row_count=10,
        output_row_count=8,
        reference_date=dt.date(2026, 8, 9),
        sink_format="parquet",
        sink_options={},
        columns=[],
        columns_suppressed=[],
        suppression=None,
        validation=None,
        composite_score=0.2,
        risk_level=RiskLevel.LOW,
        gate_decision=GateDecision.APPROVE,
        started_at=_NOW,
        finished_at=_NOW,
    )
    base.update(overrides)
    return RunManifest(**base)  # type: ignore[arg-type]


def _column_outcome(field_name: str, action: str, quarantined_count: int) -> ColumnOutcome:
    return ColumnOutcome(
        field_name=field_name,
        categories=["direct_identifier"],
        matched_rules=["some_rule"],
        resolved_by="rule:some_rule",
        justification=None,
        action=action,
        config={},
        null_count=0,
        quarantined_count=quarantined_count,
        quarantine_reasons={"unparseable_dob": quarantined_count} if quarantined_count else {},
    )


def test_record_run_outcome_increments_runs_total() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, gate_decision=GateDecision.APPROVE))
    assert (
        _metric_value("privacy_engine_runs_total", domain_pack=pack, gate_decision="approve") == 1.0
    )


def test_record_run_outcome_records_row_counts() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, input_row_count=100, output_row_count=90))
    assert _metric_value("privacy_engine_records_in_total", domain_pack=pack) == 100.0
    assert _metric_value("privacy_engine_records_out_total", domain_pack=pack) == 90.0


def test_record_run_outcome_observes_suppression_rate_when_configured() -> None:
    pack = _pack()
    suppression = SuppressionReport(
        k=5,
        quasi_ids=["dob"],
        strategy="drop",
        groups_total=8,
        groups_suppressed=1,
        rows_in=10,
        rows_out=8,
        rows_suppressed=2,
        violation_size_histogram={1: 1},
        smallest_violating_group_size=1,
    )
    record_run_outcome(_manifest(pack, input_row_count=10, suppression=suppression))
    count = _metric_value("privacy_engine_suppression_rate_count", domain_pack=pack)
    total = _metric_value("privacy_engine_suppression_rate_sum", domain_pack=pack)
    assert count == 1.0
    assert total == pytest.approx(0.2)


def test_record_run_outcome_skips_suppression_rate_when_not_configured() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, suppression=None))
    assert _metric_value("privacy_engine_suppression_rate_count", domain_pack=pack) is None


def test_record_run_outcome_observes_composite_score_when_present() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, composite_score=0.42))
    count = _metric_value("privacy_engine_composite_risk_score_count", domain_pack=pack)
    total = _metric_value("privacy_engine_composite_risk_score_sum", domain_pack=pack)
    assert count == 1.0
    assert total == pytest.approx(0.42)


def test_record_run_outcome_skips_composite_score_when_none() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, composite_score=None, risk_level=None))
    assert _metric_value("privacy_engine_composite_risk_score_count", domain_pack=pack) is None


def test_record_run_outcome_counts_quarantined_values_by_action() -> None:
    pack = _pack()
    record_run_outcome(
        _manifest(
            pack,
            columns=[
                _column_outcome("dob", "generalise_age", 3),
                _column_outcome("email", "pseudonymise", 0),
            ],
        )
    )
    assert (
        _metric_value(
            "privacy_engine_quarantined_values_total", domain_pack=pack, action="generalise_age"
        )
        == 3.0
    )
    assert (
        _metric_value(
            "privacy_engine_quarantined_values_total", domain_pack=pack, action="pseudonymise"
        )
        is None
    )


def test_record_run_outcome_on_block_also_records_a_gate_block_failure() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, gate_decision=GateDecision.BLOCK, composite_score=1.0))
    assert (
        _metric_value("privacy_engine_failures_total", domain_pack=pack, failure_kind="gate_block")
        == 1.0
    )


def test_record_run_outcome_on_approve_does_not_record_a_failure() -> None:
    pack = _pack()
    record_run_outcome(_manifest(pack, gate_decision=GateDecision.APPROVE))
    assert (
        _metric_value("privacy_engine_failures_total", domain_pack=pack, failure_kind="gate_block")
        is None
    )


def test_record_failure_increments_the_labelled_counter() -> None:
    pack = _pack()
    record_failure(domain_pack=pack, failure_kind="systemic")
    assert (
        _metric_value("privacy_engine_failures_total", domain_pack=pack, failure_kind="systemic")
        == 1.0
    )


def test_failure_kind_for_quarantine_rate_exceeded() -> None:
    exc = QuarantineRateExceededError(field_name="dob", quarantined=10, total=20, threshold=0.3)
    assert failure_kind_for(exc) == "quarantine_rate"


def test_failure_kind_for_other_systemic_errors() -> None:
    assert failure_kind_for(ConfigurationError(key="X", reason="missing")) == "systemic"
    assert (
        failure_kind_for(VaultConnectionError(operation="connect", reason="timeout")) == "systemic"
    )
