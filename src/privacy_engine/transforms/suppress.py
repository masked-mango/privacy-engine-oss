"""suppress_rare -- the frame-level k-anonymity suppression stage -- and
SuppressColumnTransform, the column-level routing fallback.

Two distinct meanings, named distinctly end to end (CLAUDE.md rule 5's
"no transform resolved -> suppress" is a DIFFERENT concept from k-anonymity
group suppression):

- suppress_column: a Transform-protocol adapter, driven by
  transform_config.yaml's routing chain, drops an entire COLUMN because no
  transform is configured for that classification.
- suppress_rare: a distinct, final orchestrator stage (NOT routed through
  the registry -- its (frame, report) return type doesn't fit the
  Transform protocol's frame-only contract), drops or masks specific ROWS
  in already-generalised quasi-identifier columns to satisfy k.
"""

from __future__ import annotations

from typing import Literal

import polars as pl
from pydantic import BaseModel, ConfigDict

from privacy_engine.core.models import Classification

SuppressStrategy = Literal["drop", "mask"]
"""'generalise' (escalate to the next configured ladder rung) and 'bucket'
are reserved for a later phase -- see domains/<pack>/transform_config.yaml's
levels ladder (transforms/transform_config.py) for the seam that would
carry escalation, and docs/adr/0009 for why suppress_rare itself stays
data-type-agnostic rather than growing awareness of ladders."""


class SuppressionReport(BaseModel):
    """quasi_ids holds column NAMES -- schema, not data, always safe to
    write to the manifest. Per-group VALUE combinations are never
    recorded anywhere in this report -- see violation_size_histogram
    below and docs/adr/0017 for why the earlier QuasiGroupViolation shape
    (now deleted) was itself a leakage risk under strategy="drop": a
    size-1 violating group's recorded combination was the literal
    statement "there existed exactly one subject with this exact
    quasi-identifier combination," reconstructing in the audit trail
    exactly what suppression had just removed from the data."""

    model_config = ConfigDict(frozen=True)

    k: int
    quasi_ids: list[str]
    strategy: SuppressStrategy
    groups_total: int
    groups_suppressed: int
    rows_in: int
    rows_out: int
    rows_suppressed: int
    violation_size_histogram: dict[int, int]
    """group_size -> number of violating groups of that size, e.g.
    {1: 12, 2: 5} = "twelve groups of one, five of two". A pure count
    structure with no pointer into the data -- the actionable form of
    "how bad is the violation," without a sorted list of raw sizes
    (close to a fingerprint of the distribution) or any group's actual
    values. Key-sorted for byte-stable JSON serialisation (dict[int, int]
    serialises with string keys; insertion order here is already
    ascending by group size) -- CLAUDE.md section 4."""
    smallest_violating_group_size: int | None
    """None when nothing violated (violation_size_histogram is empty)."""


_GROUP_SIZE_COLUMN = "_group_size"


def suppress_rare(
    frame: pl.LazyFrame, *, quasi_ids: list[str], k: int, strategy: SuppressStrategy = "drop"
) -> tuple[pl.LazyFrame, SuppressionReport]:
    """Nulls or drops rows whose quasi-id combination occurs fewer than k
    times, depending on strategy. Frame-level, NOT a per-column Transform:
    must see every row's combination at once, and returns a (frame,
    report) pair the Transform protocol's frame-only return type cannot
    express -- invoked as a distinct final orchestrator stage, not through
    the registry.

    strategy="drop" (default): rows in a violating group are removed
    entirely. rows_out < rows_in whenever any group violates -- matches
    TRANSFORM_COVERAGE.md's verified worked example exactly.
    strategy="mask": rows are kept; only their quasi_ids columns are
    nulled for violating groups. rows_out == rows_in always;
    rows_suppressed then counts rows whose quasi-ids were masked, not
    rows removed.

    Data-type-agnostic by construction: never inspects what KIND of
    quasi-identifier a column holds (a date, a structured code, a future
    geo-grid or IP-prefix output), only its current values and group
    sizes -- whatever generalisation produced those values is opaque to
    this function.

    A null already present in a quasi_id column groups with other nulls,
    so an all-null group is itself subject to k, never silently exempt.
    k<=0, empty quasi_ids, or an unimplemented strategy raise (config
    bugs, not per-row conditions). An empty INPUT frame (0 rows) is a
    legitimate state and returns unchanged with a zero-count report, not a
    crash (CLAUDE.md section 8's divide-by-zero/empty-frame lesson, though
    no division happens here at all -- the empty case is still explicitly
    handled and tested).
    """
    if k <= 0:
        raise ValueError(f"k must be positive, got {k}")
    if not quasi_ids:
        raise ValueError("quasi_ids must not be empty")
    if strategy not in ("drop", "mask"):
        raise NotImplementedError(
            f"suppress strategy {strategy!r} is reserved for a later phase; "
            "Phase 1 implements 'drop' and 'mask'"
        )

    group_size = pl.len().over(quasi_ids).alias(_GROUP_SIZE_COLUMN)
    with_size = frame.with_columns(group_size)
    is_violation = pl.col(_GROUP_SIZE_COLUMN) < k

    if strategy == "drop":
        result = with_size.filter(~is_violation).drop(_GROUP_SIZE_COLUMN)
    else:
        result = with_size.with_columns(
            [pl.when(is_violation).then(None).otherwise(pl.col(q)).alias(q) for q in quasi_ids]
        ).drop(_GROUP_SIZE_COLUMN)

    stats = with_size.select(
        pl.len().alias("total_rows"),
        is_violation.sum().alias("rows_affected"),
        pl.struct(quasi_ids).n_unique().alias("groups_total"),
    ).collect()
    total_rows = int(stats["total_rows"][0])
    rows_affected = int(stats["rows_affected"][0]) if total_rows else 0
    groups_total = int(stats["groups_total"][0]) if total_rows else 0

    # Per-group VALUES are never materialized beyond this dedup step, and
    # never leave it -- only each violating group's SIZE does (docs/adr/
    # 0017). unique(subset=quasi_ids) first collapses to one row per
    # distinct violating combination; group_by/agg on the size column
    # alone then produces the histogram without ever selecting quasi_ids
    # again.
    histogram_df = (
        with_size.filter(is_violation)
        .select([*quasi_ids, _GROUP_SIZE_COLUMN])
        .unique(subset=quasi_ids)
        .group_by(_GROUP_SIZE_COLUMN)
        .agg(pl.len().alias("count"))
        .sort(_GROUP_SIZE_COLUMN)  # ascending by group size -- stable, byte-stable JSON
        .collect()
    )
    violation_size_histogram = {
        int(row[_GROUP_SIZE_COLUMN]): int(row["count"])
        for row in histogram_df.iter_rows(named=True)
    }
    groups_suppressed = sum(violation_size_histogram.values())
    smallest_violating_group_size = (
        min(violation_size_histogram) if violation_size_histogram else None
    )

    rows_out = total_rows - rows_affected if strategy == "drop" else total_rows
    report = SuppressionReport(
        k=k,
        quasi_ids=quasi_ids,
        strategy=strategy,
        groups_total=groups_total,
        groups_suppressed=groups_suppressed,
        rows_in=total_rows,
        rows_out=rows_out,
        rows_suppressed=rows_affected,
        violation_size_histogram=violation_size_histogram,
        smallest_violating_group_size=smallest_violating_group_size,
    )
    return result, report


class SuppressColumnTransform:
    """Transform-protocol adapter: drops the classified column(s) entirely.

    Distinct from suppress_rare above -- see module docstring.
    """

    @property
    def name(self) -> str:
        return "suppress_column"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        return data.drop([c.field_name for c in classifications])
