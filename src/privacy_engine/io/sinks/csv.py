"""Sink protocol implementation for CSV files.

For inspection and interchange, not the byte-golden path (CSV's text
serialization of floats isn't writer-version-pinned the way Parquet is).
Same explicit-schema + atomic-write shape as ParquetSink -- switching
sinks is a configuration change only.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl

from privacy_engine.core.errors import SinkWriteError
from privacy_engine.core.models import Field
from privacy_engine.io.sinks._schema import validate_schema


class CsvSink:
    def __init__(self, destination: Path, *, schema: list[Field]) -> None:
        self._destination = destination
        self._schema = schema

    @property
    def sink_id(self) -> str:
        return str(self._destination)

    def write(self, data: pl.LazyFrame, *, run_id: str) -> None:
        try:
            collected = data.collect()
        except Exception as exc:  # noqa: BLE001 -- Polars raises various concrete exceptions
            raise SinkWriteError(str(self._destination), str(exc)) from exc

        validate_schema(collected, self._schema)  # SinkSchemaError propagates uncaught

        tmp = self._destination.with_suffix(self._destination.suffix + ".tmp")
        try:
            collected.write_csv(tmp)
            tmp.replace(self._destination)  # atomic on the same filesystem
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise SinkWriteError(str(self._destination), str(exc)) from exc
