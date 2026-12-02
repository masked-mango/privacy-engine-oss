"""Maps Polars dtypes to the engine's own, format-agnostic FieldDType.

Shared by csv.py and parquet.py so the mapping table exists exactly once.
core/ never imports Polars types directly -- this module is the only place
that bridges the two vocabularies (CLAUDE.md section 3: nothing outside
io/ imports a format library).
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import FieldDType


def to_field_dtype(dtype: pl.DataType) -> FieldDType:
    if dtype == pl.Boolean:
        return FieldDType.BOOLEAN
    if dtype == pl.Date:
        return FieldDType.DATE
    if isinstance(dtype, pl.Datetime):
        return FieldDType.DATETIME
    if dtype.is_integer():
        return FieldDType.INTEGER
    if dtype.is_float():
        return FieldDType.FLOAT
    if dtype == pl.Utf8:
        return FieldDType.STRING
    return FieldDType.UNKNOWN
