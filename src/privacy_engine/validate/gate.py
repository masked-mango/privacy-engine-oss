"""The risk gate -- CLAUDE.md section 1 rule 7: "no output reaches a
sink without a validation verdict attached." apply_gate() is that
verdict, never a clock or env lookup of its own -- `now` is resolved
once by the caller (orchestrator.py), the same pattern cli.py already
uses for reference_date (CLAUDE.md section 4: no now() inside a
validator).
"""

from __future__ import annotations

import datetime as dt

from privacy_engine.core.errors import GateOverrideRefusedError
from privacy_engine.policy.schema import ValidationThresholds
from privacy_engine.validate.models import (
    CompositeScore,
    GateDecision,
    GateOverride,
    GateResult,
    RiskLevel,
)


def _risk_level(score: float, thresholds: ValidationThresholds) -> RiskLevel:
    """Half-open [lo, hi) bands; CRITICAL's top is closed at 1.0
    (PHASE_3_PLAN.md section 6.2) -- score is always in [0, 1], enforced
    by CheckResult's own validator and the scorer's convex weighted mean,
    so `score >= thresholds.critical` alone correctly catches exactly 1.0."""
    if score >= thresholds.critical:
        return RiskLevel.CRITICAL
    if score >= thresholds.high:
        return RiskLevel.HIGH
    if score >= thresholds.medium:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def _natural_decision(risk_level: RiskLevel) -> GateDecision:
    if risk_level in (RiskLevel.LOW, RiskLevel.MEDIUM):
        return GateDecision.APPROVE
    if risk_level == RiskLevel.HIGH:
        return GateDecision.HOLD
    return GateDecision.BLOCK  # CRITICAL


def apply_gate(
    composite: CompositeScore,
    *,
    thresholds: ValidationThresholds,
    force: bool,
    force_reason: str | None,
    operator: str | None,
    now: dt.datetime,
) -> GateResult:
    """LOW/MEDIUM approve (data is written either way -- MEDIUM is
    flagged prominently by the caller, not a silent pass). HIGH holds;
    CRITICAL blocks. A composite_score of None (every enabled check
    COULD_NOT_RUN, or -- validate/scorer.py's documented edge case --
    every enabled check was NOT_CONFIGURED) has no risk_level at all and
    is treated as BLOCK, the same as CRITICAL: an unscored run is not
    safer than a known-critical one.

    `force=True` always requires both `force_reason` and `operator`
    (PRIVACY_ENGINE_OPERATOR, resolved by the caller -- never a fallback
    identity), regardless of what the natural decision turns out to be --
    raises GateOverrideRefusedError immediately if either is missing, so
    the requirement is not silently skipped just because it happened not
    to be needed.

    Once both are present: APPROVE is unaffected (nothing to override).
    BLOCK is refused (decision 11 -- CRITICAL, and an unscored run by the
    same reasoning, are never overridable). HOLD is the only case
    --force actually changes: the returned decision becomes APPROVE, and
    gate_override records both the override and the HOLD it replaced.
    """
    if composite.composite_score is None:
        risk_level: RiskLevel | None = None
        natural_decision = GateDecision.BLOCK
    else:
        risk_level = _risk_level(composite.composite_score, thresholds)
        natural_decision = _natural_decision(risk_level)

    if not force:
        return GateResult(risk_level=risk_level, gate_decision=natural_decision, gate_override=None)

    if force_reason is None or not force_reason.strip():
        raise GateOverrideRefusedError("an explicit --force-reason is required")
    if operator is None or not operator.strip():
        raise GateOverrideRefusedError(
            "PRIVACY_ENGINE_OPERATOR must be set to identify who is overriding the gate"
        )

    if natural_decision == GateDecision.APPROVE:
        return GateResult(risk_level=risk_level, gate_decision=natural_decision, gate_override=None)

    if natural_decision == GateDecision.BLOCK:
        raise GateOverrideRefusedError(
            "a BLOCK decision (CRITICAL risk, or an incomplete measurement) can never "
            "be overridden"
        )

    override = GateOverride(
        operator=operator, reason=force_reason, original_decision=natural_decision, forced_at=now
    )
    return GateResult(
        risk_level=risk_level, gate_decision=GateDecision.APPROVE, gate_override=override
    )
