"""Source protocol implementation for CSV files."""

from __future__ import annotations

from pathlib import Path

import polars as pl

from privacy_engine.core.errors import SourceError
from privacy_engine.core.models import Field
from privacy_engine.io.sources._polars_dtype import to_field_dtype


class CsvSource:
    def __init__(self, path: Path) -> None:
        self._path = path
        try:
            self._lazy = pl.scan_csv(path, infer_schema_length=1000)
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
