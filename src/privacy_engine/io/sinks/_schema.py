"""Shared explicit-schema validation for both sinks -- mirrors
io/sources/_polars_dtype.py's "exists exactly once" pattern.

Schema is declared explicitly and owned by the engine, never inferred from
whatever the frame happens to contain (CLAUDE.md section 3). Column order
is deterministic: sorted by Field.position.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.errors import SinkSchemaError
from privacy_engine.core.models import Field


def expected_column_order(schema: list[Field]) -> list[str]:
    return [f.name for f in sorted(schema, key=lambda f: f.position)]


def validate_schema(frame: pl.DataFrame, schema: list[Field]) -> None:
    expected = expected_column_order(schema)
    if frame.columns != expected:
        raise SinkSchemaError(expected=expected, actual=frame.columns)
