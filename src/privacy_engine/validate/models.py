"""Types internal to validate/'s own implementation -- never part of
core/types.py's Check protocol contract (that lives in core/models.py,
see its CheckResult/CheckStatus/EstimatorNote docstrings for why).
"""

from __future__ import annotations

import datetime as dt
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator

from privacy_engine.core.models import CheckResult


class DegenerateState(str, Enum):
    """The four legitimate zero-risk states a run can be in before any
    check-specific measurement runs, evaluated once, centrally, by
    validate/group_sizes.py -- never independently by each check, so
    k-anonymity and prosecutor risk cannot disagree about why the same
    run scored zero (PHASE_3_PLAN.md section 3.3).

    All four score CheckResult(status=OK, score=0.0) and gate LOW. What
    differs is the reason_code -- the only thing that lets an auditor
    reading a 0.0 tell "we suppressed every quasi-identifier" apart from
    "this taxonomy never declared one." Members are declared in fixed
    precedence order (first match wins): several can hold at once (zero
    columns implies zero surviving QIs), so evaluation order must be
    deterministic, not incidental -- CLAUDE.md section 4.
    """

    NO_COLUMNS_RELEASED = "no_columns_released"
    """Output width == 0 -- every column was suppressed."""
    EMPTY_OUTPUT = "empty_output"
    """Output height == 0 -- no rows survived (e.g. suppress_rare removed
    everything)."""
    NO_QUASI_IDENTIFIERS_DECLARED = "no_quasi_identifiers_declared"
    """The taxonomy declares zero QUASI_IDENTIFIER rules for this pack --
    there was never anything to group on."""
    NO_QUASI_IDENTIFIERS_IN_OUTPUT = "no_quasi_identifiers_in_output"
    """At least one QUASI_IDENTIFIER rule is declared, but none of the
    fields it matched survived into the output (all suppressed and/or
    allowlisted out) -- distinct from NO_QUASI_IDENTIFIERS_DECLARED,
    which is about the taxonomy, not this run's routing."""


class CompositeScore(BaseModel):
    """validate/scorer.py's output: the weighted-mean composite over a
    set of enabled checks' CheckResults, plus the renormalisation
    bookkeeping that keeps "we didn't measure this" (NOT_CONFIGURED)
    distinguishable from "we measured fewer things" in the manifest
    (PHASE_3_PLAN.md section 3.2, decision 9).
    """

    model_config = ConfigDict(frozen=True)

    composite_score: float | None
    """None whenever the run must be BLOCKed before scoring: any enabled
    check returned COULD_NOT_RUN (decision 8), or -- an edge case the
    locked decisions do not name directly -- every enabled check turned
    out NOT_CONFIGURED, leaving nothing to average. Both are treated as
    "no measurement exists," the same conservative reading as decision 8,
    documented in scorer.py's compute_composite_score docstring."""
    weights_renormalised: bool
    checks_not_configured: list[str]
    effective_weights: dict[str, float]
    """Check name -> its renormalised weight, for exactly the checks that
    contributed to composite_score. Empty when composite_score is None.
    Sums to 1.0 by construction when non-empty."""


class ValidationReport(BaseModel):
    """The per-check detail nested under RunManifest.validation --
    composite_score/risk_level/gate_decision/weights_renormalised/
    checks_not_configured are recorded as RunManifest's own top-level
    fields (PHASE_3_PLAN.md section 7), not duplicated here, so an
    operator scanning the manifest's top level sees the verdict without
    drilling into check-by-check detail; this is where they drill in."""

    model_config = ConfigDict(frozen=True)

    checks: list[CheckResult]


class RiskLevel(str, Enum):
    """The composite_score, mapped through policy.yaml's validation.
    thresholds -- half-open [lo, hi) bands, the top closed at 1.0
    (PHASE_3_PLAN.md section 6.2). None (not a RiskLevel member) when
    composite_score itself is None -- validate/gate.py never invents a
    risk level for a run that was never scored."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class GateDecision(str, Enum):
    """The gate's final word on a run, AFTER any --force override is
    applied -- PHASE_3_PLAN.md section 6.4. APPROVE writes data; HOLD and
    BLOCK do not. HOLD (natural HIGH) is the only decision --force can
    turn into APPROVE; BLOCK (natural CRITICAL, or an unscored run) never
    is (decision 11)."""

    APPROVE = "approve"
    HOLD = "hold"
    BLOCK = "block"


class GateOverride(BaseModel):
    """Recorded on the manifest only when --force actually changed the
    outcome (a HOLD turned into an APPROVE) -- both the override's own
    facts and the decision it replaced, so an auditor sees what a naive
    "just overwrite the verdict" implementation would have destroyed
    (PHASE_3_PLAN.md section 6.4)."""

    model_config = ConfigDict(frozen=True)

    operator: str
    reason: str
    original_decision: GateDecision
    forced_at: dt.datetime

    @field_validator("operator", "reason")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be empty or whitespace-only")
        return v


class GateResult(BaseModel):
    """validate/gate.py's output -- risk_level is None exactly when
    composite_score is None (nothing was scored); gate_decision is always
    set, since CLAUDE.md section 1 rule 7 requires a verdict for every
    run, scored or not."""

    model_config = ConfigDict(frozen=True)

    risk_level: RiskLevel | None
    gate_decision: GateDecision
    gate_override: GateOverride | None
