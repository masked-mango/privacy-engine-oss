"""Marketer risk: an attacker who wants to re-identify SOME fraction of
records as cheaply as possible, not one specific target.
mean(1 / group_size) over released records -- see docs/adr/0018.

Computed as groups_total / rows_total, which is algebraically the same
number: a group of size g contributes g records each valued 1/g, i.e.
g * (1/g) = 1 per group regardless of its size, so the per-record mean
of 1/group_size collapses to (number of groups) / (number of records).
tests/unit/test_marketer_risk.py verifies this identity directly against
the literal per-record formula rather than asserting it on the comment's
word alone.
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
    rows_total = int(grouped[GROUP_SIZE_COLUMN].sum())
    groups_total = grouped.height
    return CheckResult(
        name="marketer_risk",
        status=CheckStatus.OK,
        score=groups_total / rows_total,
        detail={"groups_total": groups_total, "rows_total": rows_total},
    )


class MarketerRiskCheck:
    """config: {'any_quasi_identifiers_declared': bool (required)}."""

    @property
    def name(self) -> str:
        return "marketer_risk"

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
