"""The quarantine side-channel convention shared by every generalise transform.

Transform.apply() (core/types.py, locked in Phase 0) returns only a
pl.LazyFrame -- there is no report channel for per-value quarantine reason
codes. Each generalise transform's adapter emits a hidden sidecar column
alongside the transformed value, named by quarantine_column_name().
orchestrator.py tallies every sidecar via .value_counts() at the one point
the frame is collected, then strips all sidecar columns before any Sink
ever sees the frame -- they are engine bookkeeping, never data.
"""

from __future__ import annotations

QUARANTINE_COLUMN_PREFIX = "__quarantine_reason__"


def quarantine_column_name(field_name: str) -> str:
    return f"{QUARANTINE_COLUMN_PREFIX}{field_name}"
