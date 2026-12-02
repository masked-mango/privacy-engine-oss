"""k-anonymity: the fraction of released rows sitting in a quasi-identifier
group smaller than the configured k.

Score is a RATE (rows in violating groups / total released rows), not a
raw count, so it is comparable across dataset sizes -- see docs/adr/0018.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate._config import optional_int, require_bool
from privacy_engine.validate.group_sizes import (
    GROUP_SIZE_COLUMN,
    compute_group_sizes,
    degenerate_result,
)
from privacy_engine.validate.models import DegenerateState


def _score(grouped: pl.DataFrame, *, k: int) -> CheckResult:
    sizes = grouped[GROUP_SIZE_COLUMN]
    rows_total = int(sizes.sum())
    violating = grouped.filter(pl.col(GROUP_SIZE_COLUMN) < k)
    groups_below_k = violating.height
    rows_in_violating_groups = int(violating[GROUP_SIZE_COLUMN].sum()) if groups_below_k else 0
    return CheckResult(
        name="k_anonymity",
        status=CheckStatus.OK,
        score=rows_in_violating_groups / rows_total,
        detail={
            "k": k,
            "groups_total": grouped.height,
            "groups_below_k": groups_below_k,
            "min_group_size": int(sizes.min()),  # type: ignore[arg-type]
            "rows_in_violating_groups": rows_in_violating_groups,
            "rows_total": rows_total,
        },
    )


class KAnonymityCheck:
    """config: {'k': int (optional -- validate/scorer.py's caller resolves
    validation.k falling back to policy.suppress_rare.k before building
    this dict; absent here means neither was declared), NOT the raw
    policy.yaml keys}, 'any_quasi_identifiers_declared': bool (required)."""

    @property
    def name(self) -> str:
        return "k_anonymity"

    def run(
        self, data: pl.LazyFrame, *, quasi_identifiers: list[str], config: dict[str, object]
    ) -> CheckResult:
        any_declared = require_bool(config, "any_quasi_identifiers_declared")
        k = optional_int(config, "k")
        if k is None:
            return CheckResult(
                name=self.name,
                status=CheckStatus.COULD_NOT_RUN,
                score=None,
                reason_code="k_not_declared",
            )

        grouped = compute_group_sizes(
            data,
            quasi_identifiers=quasi_identifiers,
            any_quasi_identifiers_declared=any_declared,
        )
        if isinstance(grouped, DegenerateState):
            return degenerate_result(self.name, grouped)
        return _score(grouped, k=k)
