"""The one shared primitive every check in validate/ groups on.

Computed once per check, not shared as a cached value across checks --
each check independently groups a comparatively small aggregate (the
raw output frame is scanned once per check via group-by, not five
times materialized in full), which keeps every Check.run() call
self-contained and pure (core/types.py's Check protocol) rather than
threading shared state between checks.

Evaluating the four degenerate states (validate/models.py's
DegenerateState) here, once, centrally, is what keeps k-anonymity
and prosecutor/marketer/journalist risk from disagreeing about why the
same run scored zero (PHASE_3_PLAN.md section 3.3) -- every check maps
the SAME DegenerateState to CheckResult(status=OK, score=0.0,
reason_code=state.value) rather than deriving its own verdict.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate.models import DegenerateState

GROUP_SIZE_COLUMN = "_group_size"


def shared_degenerate_state(
    data: pl.LazyFrame,
    *,
    quasi_identifiers: list[str],
    any_quasi_identifiers_declared: bool,
) -> DegenerateState | None:
    """The four-state precedence check every QI-grouping check shares,
    extracted from compute_group_sizes so a check whose grouping needs
    MORE than just quasi_identifiers (validate/l_diversity.py's
    additional sensitive-attribute precondition) can run this exact same
    check first, then layer its own additional states after, without
    duplicating the four-state logic byte for byte. Returns None when
    none of the four states apply -- the frame is non-degenerate and
    ready to group on.

    Fixed precedence order, first match wins:

    1. NO_COLUMNS_RELEASED   -- the output frame has zero columns.
    2. EMPTY_OUTPUT          -- the output frame has zero rows.
    3. NO_QUASI_IDENTIFIERS_DECLARED -- any_quasi_identifiers_declared is
       False: the taxonomy never declared a QUASI_IDENTIFIER rule for
       this pack.
    4. NO_QUASI_IDENTIFIERS_IN_OUTPUT -- quasi_identifiers is empty even
       though the taxonomy declared at least one: every matching field
       was suppressed and/or allowlisted out of this run's output.

    `quasi_identifiers` must already be the resolved PHASE_3_PLAN.md
    section 4.1 set -- classification provenance intersected with columns
    actually present in `data` -- never re-derived or inferred here.
    """
    columns = data.collect_schema().names()
    if not columns:
        return DegenerateState.NO_COLUMNS_RELEASED

    row_count = data.select(pl.len()).collect().item()
    if row_count == 0:
        return DegenerateState.EMPTY_OUTPUT

    if not any_quasi_identifiers_declared:
        return DegenerateState.NO_QUASI_IDENTIFIERS_DECLARED

    if not quasi_identifiers:
        return DegenerateState.NO_QUASI_IDENTIFIERS_IN_OUTPUT

    return None


def compute_group_sizes(
    data: pl.LazyFrame,
    *,
    quasi_identifiers: list[str],
    any_quasi_identifiers_declared: bool,
) -> pl.DataFrame | DegenerateState:
    """Returns a DataFrame with one row per distinct quasi_identifiers
    value combination and a GROUP_SIZE_COLUMN count, sorted by the QI
    columns for determinism (CLAUDE.md section 4) -- or one of
    shared_degenerate_state's four DegenerateState values.

    This function never divides by a group size, so the degenerate-state
    short-circuit below is also the CLAUDE.md section 8 divide-by-zero
    guard: `1.0 / min(group_size)` is only ever reached by a caller once
    this has returned a non-empty, non-degenerate frame.
    """
    state = shared_degenerate_state(
        data,
        quasi_identifiers=quasi_identifiers,
        any_quasi_identifiers_declared=any_quasi_identifiers_declared,
    )
    if state is not None:
        return state

    grouped = (
        data.group_by(quasi_identifiers)
        .agg(pl.len().alias(GROUP_SIZE_COLUMN))
        .sort(quasi_identifiers)
        .collect()
    )
    return grouped


def degenerate_result(name: str, state: DegenerateState) -> CheckResult:
    """Every check maps a DegenerateState to the SAME verdict shape --
    called here, once, so k-anonymity and prosecutor/marketer/journalist
    risk cannot independently drift on what a degenerate run reports
    (PHASE_3_PLAN.md section 3.3). All four states score identically;
    reason_code is the only thing that carries which one applied."""
    return CheckResult(name=name, status=CheckStatus.OK, score=0.0, reason_code=state.value)
