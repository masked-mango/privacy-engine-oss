"""The composite risk score: a weighted mean over OK checks, computed
from a sorted list -- never dict iteration (CLAUDE.md section 4).
"""

from __future__ import annotations

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate.models import CompositeScore


def compute_composite_score(
    results: list[CheckResult], *, weights: dict[str, float]
) -> CompositeScore:
    """Weighted mean over every OK result, in sorted check-name order.

    Any COULD_NOT_RUN among `results` short-circuits: composite_score is
    None before any weighting or renormalisation happens at all --
    validate/gate.py must treat None as BLOCK (PHASE_3_PLAN.md decision
    8), regardless of what every other check scored.

    NOT_CONFIGURED results are excluded and the remaining OK checks'
    weights are renormalised to sum to 1.0, recorded in
    weights_renormalised/effective_weights -- a composite of 0.3 over two
    checks must never be indistinguishable, in the manifest, from 0.3
    over four (decision 9).

    Edge case the 14 locked decisions do not name directly: if EVERY
    result is NOT_CONFIGURED (none COULD_NOT_RUN, none OK), there is
    nothing to average. composite_score is None here too -- gate.py must
    never auto-approve a run with no actual measurement behind it. This
    is a deliberate, documented extension of decision 8's spirit ("no
    measurement exists" blocks), not a reopening of a locked decision.

    `weights` must have an entry for every result's name that is
    reachable via OK or COULD_NOT_RUN status -- an omitted weight for a
    check that turns out OK is a caller wiring bug (KeyError), not a
    data condition this function degrades gracefully for.
    """
    could_not_run = sorted(r.name for r in results if r.status == CheckStatus.COULD_NOT_RUN)
    not_configured = sorted(r.name for r in results if r.status == CheckStatus.NOT_CONFIGURED)
    ok_results = sorted((r for r in results if r.status == CheckStatus.OK), key=lambda r: r.name)

    if could_not_run or not ok_results:
        return CompositeScore(
            composite_score=None,
            weights_renormalised=False,
            checks_not_configured=not_configured,
            effective_weights={},
        )

    ok_weight_sum = sum(weights[r.name] for r in ok_results)
    effective_weights = {r.name: weights[r.name] / ok_weight_sum for r in ok_results}

    composite = 0.0
    for r in ok_results:
        # guaranteed when status is OK  # noqa: claim-reviewed
        assert r.score is not None
        composite += effective_weights[r.name] * r.score

    return CompositeScore(
        composite_score=composite,
        weights_renormalised=bool(not_configured),
        checks_not_configured=not_configured,
        effective_weights=effective_weights,
    )
