"""Uniqueness: the share of released records whose quasi-identifier
combination occurs exactly once.

Derivable from the same group-size frame as k-anonymity at k=1, kept as
its own check for reporting emphasis -- see docs/adr/0018.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate._config import require_bool
from privacy_engine.validate.group_sizes import (
    GROUP_SIZE_COLUMN,
    compute_group_sizes,
    degenerate_result,
)
from privacy_engine.validate.models import DegenerateState


def _score(grouped: pl.DataFrame) -> CheckResult:
    sizes = grouped[GROUP_SIZE_COLUMN]
    rows_total = int(sizes.sum())
    unique_groups = grouped.filter(pl.col(GROUP_SIZE_COLUMN) == 1)
    unique_rows = unique_groups.height  # each size-1 group is exactly one row
    return CheckResult(
        name="uniqueness",
        status=CheckStatus.OK,
        score=unique_rows / rows_total,
        detail={
            "groups_total": grouped.height,
            "unique_groups": unique_rows,
            "rows_total": rows_total,
        },
    )


class UniquenessCheck:
    """config: {'any_quasi_identifiers_declared': bool (required)}. No
    other configuration -- uniqueness has no undeclared-threshold failure
    mode, so it is never COULD_NOT_RUN."""

    @property
    def name(self) -> str:
        return "uniqueness"

    def run(
        self, data: pl.LazyFrame, *, quasi_identifiers: list[str], config: dict[str, object]
    ) -> CheckResult:
        any_declared = require_bool(config, "any_quasi_identifiers_declared")
        grouped = compute_group_sizes(
            data,
            quasi_identifiers=quasi_identifiers,
            any_quasi_identifiers_declared=any_declared,
        )
        if isinstance(grouped, DegenerateState):
            return degenerate_result(self.name, grouped)
        return _score(grouped)
