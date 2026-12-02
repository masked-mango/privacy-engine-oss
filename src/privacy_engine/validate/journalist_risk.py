"""Journalist risk: an attacker with no prior knowledge of who is in the
sample, searching for any identifiable record -- depends on POPULATION
uniqueness (Fk), not sample uniqueness (fk), which is not computable from
the released data alone. docs/adr/0018 records the research behind this
and why the estimator below is deliberately labelled as the crudest of
the three approaches the literature uses, not presented as a definitive
figure.

Estimator: "uniform_sampling_fraction". Given a declared population_size
N and released row count n, sampling_fraction = n / N; each sample
group's population frequency is estimated as Fk_hat = group_size /
sampling_fraction under a simple-random-sample assumption. The reported
score is mean(1 / Fk_hat) over released records, which -- by the same
per-group-contribution algebra as marketer_risk.py -- collapses to
groups_total / population_size. See tests/unit/test_journalist_risk.py
for the identity verified directly, not asserted on this comment's word.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus, EstimatorNote
from privacy_engine.validate._config import optional_int, require_bool
from privacy_engine.validate.group_sizes import (
    GROUP_SIZE_COLUMN,
    compute_group_sizes,
    degenerate_result,
)
from privacy_engine.validate.models import DegenerateState

ESTIMATOR_NAME = "uniform_sampling_fraction"


def _score(grouped: pl.DataFrame, *, population_size: int) -> CheckResult:
    rows_total = int(grouped[GROUP_SIZE_COLUMN].sum())
    groups_total = grouped.height
    sampling_fraction = rows_total / population_size
    return CheckResult(
        name="journalist_risk",
        status=CheckStatus.OK,
        score=groups_total / population_size,
        detail={
            "population_size": population_size,
            "groups_total": groups_total,
            "rows_total": rows_total,
        },
        estimator=EstimatorNote(
            estimator=ESTIMATOR_NAME,
            assumptions=[
                f"Simple random sample from a population of {population_size:,}.",
                "Population frequencies grossed up uniformly; per-record sampling "
                "weights are not used.",
                "Not comparable to weighted or super-population (negative binomial) "
                "estimates such as sdcMicro's or ARX's.",
            ],
            parameters={"population_size": population_size, "sampling_fraction": sampling_fraction},
        ),
    )


class JournalistRiskCheck:
    """config: {'population_size': int | None, 'any_quasi_identifiers_
    declared': bool (required)}. population_size absent -> NOT_CONFIGURED
    (this check is opt-in). Declared but <= 0, or smaller than the
    released row count (a population cannot be smaller than an observed
    sample of it) -> COULD_NOT_RUN, never a default substituted."""

    @property
    def name(self) -> str:
        return "journalist_risk"

    def run(
        self, data: pl.LazyFrame, *, quasi_identifiers: list[str], config: dict[str, object]
    ) -> CheckResult:
        any_declared = require_bool(config, "any_quasi_identifiers_declared")
        population_size = optional_int(config, "population_size")
        if population_size is None:
            return CheckResult(name=self.name, status=CheckStatus.NOT_CONFIGURED, score=None)
        if population_size <= 0:
            return CheckResult(
                name=self.name,
                status=CheckStatus.COULD_NOT_RUN,
                score=None,
                reason_code="population_size_not_positive",
            )

        grouped = compute_group_sizes(
            data,
            quasi_identifiers=quasi_identifiers,
            any_quasi_identifiers_declared=any_declared,
        )
        if isinstance(grouped, DegenerateState):
            return degenerate_result(self.name, grouped)

        rows_total = int(grouped[GROUP_SIZE_COLUMN].sum())
        if population_size < rows_total:
            return CheckResult(
                name=self.name,
                status=CheckStatus.COULD_NOT_RUN,
                score=None,
                reason_code="population_size_smaller_than_released_rows",
            )
        return _score(grouped, population_size=population_size)
