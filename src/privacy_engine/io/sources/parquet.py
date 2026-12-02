"""Source protocol implementation for Parquet files.

Parquet carries its own schema (no infer_schema_length ambiguity the way
CSV has), so dtype fidelity is generally better than CSV's string-inference
path. That does not affect *category* classification here -- matching is
field-name-driven, not dtype-driven -- but it is why a golden dataset's CSV
and Parquet variants could theoretically diverge on dtype even though they
never diverge on classification.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl

from privacy_engine.core.errors import SourceError
from privacy_engine.core.models import Field
from privacy_engine.io.sources._polars_dtype import to_field_dtype


class ParquetSource:
    def __init__(self, path: Path) -> None:
        self._path = path
        try:
            self._lazy = pl.scan_parquet(path)
        except Exception as exc:  # noqa: BLE001 -- Polars raises various concrete exceptions
            raise SourceError(str(path), str(exc)) from exc

    @property
    def source_id(self) -> str:
        return str(self._path)

    def read(self) -> pl.LazyFrame:
        return self._lazy

    def read_schema(self) -> list[Field]:
        try:
            schema = self._lazy.collect_schema()
        except Exception as exc:  # noqa: BLE001
            raise SourceError(str(self._path), str(exc)) from exc

        return [
            Field(name=name, dtype=to_field_dtype(dtype), position=i)
            for i, (name, dtype) in enumerate(schema.items())
        ]
