"""Prosecutor risk: an attacker who already knows their target is in the
released dataset. 1 / min(group_size) over the released quasi-identifier
groups -- computable from the sample alone (ARX describes its prosecutor
measures as "based on the sample itself"). See docs/adr/0018.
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
    min_group_size = int(grouped[GROUP_SIZE_COLUMN].min())  # type: ignore[arg-type]
    return CheckResult(
        name="prosecutor_risk",
        status=CheckStatus.OK,
        score=1.0 / min_group_size,
        detail={
            "groups_total": grouped.height,
            "min_group_size": min_group_size,
        },
    )


class ProsecutorRiskCheck:
    """config: {'any_quasi_identifiers_declared': bool (required)}."""

    @property
    def name(self) -> str:
        return "prosecutor_risk"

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
