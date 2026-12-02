import datetime as dt

import pytest
from pydantic import ValidationError

from privacy_engine.core.errors import GateOverrideRefusedError
from privacy_engine.policy.schema import ValidationThresholds
from privacy_engine.validate.gate import apply_gate
from privacy_engine.validate.models import CompositeScore, GateDecision, GateOverride, RiskLevel

_THRESHOLDS = ValidationThresholds(medium=0.25, high=0.50, critical=0.75)
_NOW = dt.datetime(2026, 8, 11, 12, 0, 0, tzinfo=dt.UTC)


def _composite(score: float | None) -> CompositeScore:
    return CompositeScore(
        composite_score=score,
        weights_renormalised=False,
        checks_not_configured=[],
        effective_weights={} if score is None else {"k_anonymity": 1.0},
    )


def _gate(score: float | None, **kwargs: object) -> object:
    kwargs.setdefault("force", False)
    kwargs.setdefault("force_reason", None)
    kwargs.setdefault("operator", None)
    kwargs.setdefault("now", _NOW)
    return apply_gate(_composite(score), thresholds=_THRESHOLDS, **kwargs)  # type: ignore[arg-type]


# --- threshold mapping, half-open bands, top closed -------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, RiskLevel.LOW),
        (0.24, RiskLevel.LOW),
        (0.25, RiskLevel.MEDIUM),  # exactly medium -> MEDIUM (upper band)
        (0.49, RiskLevel.MEDIUM),
        (0.50, RiskLevel.HIGH),  # exactly high -> HIGH
        (0.74, RiskLevel.HIGH),
        (0.75, RiskLevel.CRITICAL),  # exactly critical -> CRITICAL
        (0.99, RiskLevel.CRITICAL),
        (1.0, RiskLevel.CRITICAL),  # top is closed, not open
    ],
)
def test_threshold_bands(score: float, expected: RiskLevel) -> None:
    result = _gate(score)
    assert result.risk_level == expected  # type: ignore[attr-defined]


# --- natural decisions -------------------------------------------------------


def test_low_approves_and_writes() -> None:
    result = _gate(0.1)
    assert result.gate_decision == GateDecision.APPROVE  # type: ignore[attr-defined]
    assert result.gate_override is None  # type: ignore[attr-defined]


def test_medium_approves_but_is_flagged_by_risk_level() -> None:
    """MEDIUM still approves (data is written) -- 'flagged' is carried by
    risk_level itself, not a different gate_decision value from LOW."""
    result = _gate(0.3)
    assert result.gate_decision == GateDecision.APPROVE  # type: ignore[attr-defined]
    assert result.risk_level == RiskLevel.MEDIUM  # type: ignore[attr-defined]


def test_high_holds() -> None:
    result = _gate(0.6)
    assert result.gate_decision == GateDecision.HOLD  # type: ignore[attr-defined]
    assert result.gate_override is None  # type: ignore[attr-defined]


def test_critical_blocks() -> None:
    result = _gate(0.9)
    assert result.gate_decision == GateDecision.BLOCK  # type: ignore[attr-defined]


def test_no_composite_score_blocks_with_no_risk_level() -> None:
    """COULD_NOT_RUN (or every check NOT_CONFIGURED) -> composite_score
    is None -- BLOCK, same as CRITICAL, with no risk_level at all."""
    result = _gate(None)
    assert result.gate_decision == GateDecision.BLOCK  # type: ignore[attr-defined]
    assert result.risk_level is None  # type: ignore[attr-defined]


# --- --force: always requires reason + operator, regardless of decision ----


def test_force_without_reason_refused_even_on_a_low_run() -> None:
    with pytest.raises(GateOverrideRefusedError, match="force-reason"):
        _gate(0.1, force=True, force_reason=None, operator="i.ema")


def test_force_without_operator_refused_even_on_a_low_run() -> None:
    with pytest.raises(GateOverrideRefusedError, match="PRIVACY_ENGINE_OPERATOR"):
        _gate(0.1, force=True, force_reason="business justification", operator=None)


def test_force_with_blank_reason_refused() -> None:
    with pytest.raises(GateOverrideRefusedError, match="force-reason"):
        _gate(0.6, force=True, force_reason="   ", operator="i.ema")


def test_force_with_blank_operator_refused() -> None:
    with pytest.raises(GateOverrideRefusedError, match="PRIVACY_ENGINE_OPERATOR"):
        _gate(0.6, force=True, force_reason="business justification", operator="   ")


def test_force_never_falls_back_to_an_implicit_identity() -> None:
    """No $USER, no getpass.getuser(), no hostname -- operator must come
    from the caller explicitly (PHASE_3_PLAN.md section 6.4)."""
    with pytest.raises(GateOverrideRefusedError):
        _gate(0.6, force=True, force_reason="reason", operator="")


# --- --force: effect on each natural decision -------------------------------


def test_force_on_approve_is_a_harmless_no_op() -> None:
    result = _gate(0.1, force=True, force_reason="just in case", operator="i.ema")
    assert result.gate_decision == GateDecision.APPROVE  # type: ignore[attr-defined]
    assert result.gate_override is None  # type: ignore[attr-defined]


def test_force_on_hold_overrides_to_approve_and_records_the_override() -> None:
    result = _gate(0.6, force=True, force_reason="urgent release", operator="i.ema")
    assert result.gate_decision == GateDecision.APPROVE  # type: ignore[attr-defined]
    override = result.gate_override  # type: ignore[attr-defined]
    assert override is not None
    assert override.operator == "i.ema"
    assert override.reason == "urgent release"
    assert override.original_decision == GateDecision.HOLD
    assert override.forced_at == _NOW


def test_force_on_critical_block_is_refused() -> None:
    with pytest.raises(GateOverrideRefusedError, match="never be overridden"):
        _gate(0.9, force=True, force_reason="urgent release", operator="i.ema")


def test_force_on_unscored_block_is_refused() -> None:
    """decision 11's non-overridability extends to the None-composite-
    score BLOCK case by the same reasoning -- an unknown risk must not be
    easier to force through than a known critical one."""
    with pytest.raises(GateOverrideRefusedError, match="never be overridden"):
        _gate(None, force=True, force_reason="urgent release", operator="i.ema")


# --- GateOverride's own model-level guard (defense in depth) ---------------


@pytest.mark.parametrize("field", ["operator", "reason"])
def test_gate_override_rejects_a_blank_field_directly(field: str) -> None:
    """apply_gate() already refuses a blank operator/reason before ever
    constructing GateOverride -- this exercises the model's OWN guard, in
    case GateOverride is ever constructed some other way."""
    defaults: dict[str, object] = {
        "operator": "i.ema",
        "reason": "urgent release",
        "original_decision": GateDecision.HOLD,
        "forced_at": _NOW,
    }
    defaults[field] = "   "
    with pytest.raises(ValidationError, match="empty or whitespace-only"):
        GateOverride(**defaults)  # type: ignore[arg-type]
