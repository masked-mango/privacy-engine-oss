"""Sink protocol implementation for Parquet files.

Phase 1's default/production sink, golden-file byte-tested. Written via
DataFrame.write_parquet (Polars, not PyArrow): Polars stamps
"created_by: Polars" with no version, byte-stable across writes; PyArrow
stamps a version string that would break a byte-comparison golden test on
an unrelated dependency bump (CLAUDE.md section 11).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import polars as pl

from privacy_engine.core.errors import SinkWriteError
from privacy_engine.core.models import Field
from privacy_engine.io.sinks._schema import validate_schema

ParquetCompression = Literal["lz4", "uncompressed", "snappy", "gzip", "brotli", "zstd"]
DEFAULT_COMPRESSION: ParquetCompression = "snappy"


class ParquetSink:
    def __init__(
        self,
        destination: Path,
        *,
        schema: list[Field],
        compression: ParquetCompression = DEFAULT_COMPRESSION,
    ) -> None:
        self._destination = destination
        self._schema = schema
        self._compression = compression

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
            collected.write_parquet(tmp, compression=self._compression)
            tmp.replace(self._destination)  # atomic on the same filesystem
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise SinkWriteError(str(self._destination), str(exc)) from exc
