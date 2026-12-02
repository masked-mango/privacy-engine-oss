"""l-diversity: PHASE_7_PLAN.md section 4.

For each quasi-identifier group, diversity = the number of distinct
sensitive-attribute value combinations within that group. A group with
diversity below the configured `l` threshold is a violation: even a
group that fully satisfies k-anonymity (every member indistinguishable
on quasi-identifiers) can still leak the sensitive attribute outright if
every member happens to share the same value -- the "homogeneity attack"
k-anonymity alone does not close. l-diversity measures the thing
k-anonymity structurally cannot: not "how many records look alike," but
"how much does looking alike actually protect the sensitive value."

Score is a RATE (rows in violating groups / total released rows), the
identical shape k_anonymity.py already uses, for the identical reason
(docs/adr/0018): comparable across dataset sizes, not a raw count.

The sensitive attribute is a SET of one or more columns, never a single
hardcoded one -- orchestrator.py resolves it from classification
provenance (Category.SENSITIVE_ATTRIBUTE) intersected with columns
actually present in the output, exactly mirroring how quasi_identifiers
is resolved (PHASE_3_PLAN.md section 4.1's "from classification, never
inference" instinct, decision 5, applied to this new surface). When more
than one sensitive-attribute column survives into the output, this check
treats each row's combined tuple of sensitive values as the thing being
counted for diversity -- not an arbitrary "pick the first one."
"""

from __future__ import annotations

from enum import Enum

import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate._config import optional_int, require_bool, require_str_list
from privacy_engine.validate.group_sizes import (
    GROUP_SIZE_COLUMN,
    degenerate_result,
    shared_degenerate_state,
)
from privacy_engine.validate.models import DegenerateState

DIVERSITY_COLUMN = "_diversity"


class SensitiveAttributeDegenerateState(str, Enum):
    """l-diversity's own two additional degenerate states, checked AFTER
    validate/group_sizes.py's shared four-state precedence chain (this
    check needs everything those four states already guard against, plus
    a sensitive attribute to measure diversity over). Deliberately NOT
    added to validate/models.py's DegenerateState -- that enum is shared
    infrastructure all five pre-existing checks depend on identically;
    these two conditions are specific to l-diversity alone, so folding
    them in would make DegenerateState's own "all four score identically"
    contract a lie for the checks that don't care about sensitive
    attributes at all.
    """

    NO_SENSITIVE_ATTRIBUTES_DECLARED = "no_sensitive_attributes_declared"
    """The taxonomy declares zero SENSITIVE_ATTRIBUTE rules for this pack
    -- there was never a sensitive value to protect via diversity."""
    NO_SENSITIVE_ATTRIBUTES_IN_OUTPUT = "no_sensitive_attributes_in_output"
    """At least one SENSITIVE_ATTRIBUTE rule is declared, but none of the
    fields it matched survived into the output (all suppressed and/or
    allowlisted out) -- distinct from NO_SENSITIVE_ATTRIBUTES_DECLARED,
    which is about the taxonomy, not this run's routing."""


def _compute_group_diversity(
    data: pl.LazyFrame,
    *,
    quasi_identifiers: list[str],
    sensitive_attributes: list[str],
    any_quasi_identifiers_declared: bool,
    any_sensitive_attributes_declared: bool,
) -> pl.DataFrame | DegenerateState | SensitiveAttributeDegenerateState:
    state = shared_degenerate_state(
        data,
        quasi_identifiers=quasi_identifiers,
        any_quasi_identifiers_declared=any_quasi_identifiers_declared,
    )
    if state is not None:
        return state

    if not any_sensitive_attributes_declared:
        return SensitiveAttributeDegenerateState.NO_SENSITIVE_ATTRIBUTES_DECLARED

    if not sensitive_attributes:
        return SensitiveAttributeDegenerateState.NO_SENSITIVE_ATTRIBUTES_IN_OUTPUT

    grouped = (
        data.group_by(quasi_identifiers)
        .agg(
            pl.len().alias(GROUP_SIZE_COLUMN),
            pl.struct(sensitive_attributes).n_unique().alias(DIVERSITY_COLUMN),
        )
        .sort(quasi_identifiers)
        .collect()
    )
    return grouped


def _score(grouped: pl.DataFrame, *, l_threshold: int) -> CheckResult:
    sizes = grouped[GROUP_SIZE_COLUMN]
    rows_total = int(sizes.sum())
    violating = grouped.filter(pl.col(DIVERSITY_COLUMN) < l_threshold)
    groups_below_l = violating.height
    rows_in_violating_groups = int(violating[GROUP_SIZE_COLUMN].sum()) if groups_below_l else 0
    return CheckResult(
        name="l_diversity",
        status=CheckStatus.OK,
        score=rows_in_violating_groups / rows_total,
        detail={
            "l": l_threshold,
            "groups_total": grouped.height,
            "groups_below_l": groups_below_l,
            "min_diversity": int(grouped[DIVERSITY_COLUMN].min()),  # type: ignore[arg-type]
            "rows_in_violating_groups": rows_in_violating_groups,
            "rows_total": rows_total,
        },
    )


class LDiversityCheck:
    """config: {'l': int | None (validation.l; None means not declared,
    the same COULD_NOT_RUN-on-absence choice k_anonymity makes for 'k'
    when neither validation.k nor suppress_rare.k is set -- l-diversity
    has no suppress_rare-style fallback source, so 'l' unset is always
    COULD_NOT_RUN, never a silent default), 'sensitive_attributes':
    list[str] (resolved from classification provenance, may be empty),
    'any_quasi_identifiers_declared': bool, 'any_sensitive_attributes_declared':
    bool}."""

    @property
    def name(self) -> str:
        return "l_diversity"

    def run(
        self, data: pl.LazyFrame, *, quasi_identifiers: list[str], config: dict[str, object]
    ) -> CheckResult:
        any_qi_declared = require_bool(config, "any_quasi_identifiers_declared")
        any_sensitive_declared = require_bool(config, "any_sensitive_attributes_declared")
        sensitive_attributes = require_str_list(config, "sensitive_attributes")
        l_threshold = optional_int(config, "l")
        if l_threshold is None:
            return CheckResult(
                name=self.name,
                status=CheckStatus.COULD_NOT_RUN,
                score=None,
                reason_code="l_not_declared",
            )

        grouped = _compute_group_diversity(
            data,
            quasi_identifiers=quasi_identifiers,
            sensitive_attributes=sensitive_attributes,
            any_quasi_identifiers_declared=any_qi_declared,
            any_sensitive_attributes_declared=any_sensitive_declared,
        )
        if isinstance(grouped, DegenerateState):
            return degenerate_result(self.name, grouped)
        if isinstance(grouped, SensitiveAttributeDegenerateState):
            return CheckResult(
                name=self.name, status=CheckStatus.OK, score=0.0, reason_code=grouped.value
            )
        return _score(grouped, l_threshold=l_threshold)
