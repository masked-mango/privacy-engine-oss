from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.errors import SinkSchemaError, SinkWriteError
from privacy_engine.core.models import Field, FieldDType
from privacy_engine.io.sinks.parquet import ParquetSink


def _schema() -> list[Field]:
    return [
        Field(name="name", dtype=FieldDType.STRING, position=0),
        Field(name="age", dtype=FieldDType.INTEGER, position=1),
    ]


def test_write_round_trips_content(tmp_path: Path) -> None:
    destination = tmp_path / "out.parquet"
    sink = ParquetSink(destination, schema=_schema())
    frame = pl.DataFrame({"name": ["Ada", "Grace"], "age": [30, 40]}).lazy()

    sink.write(frame, run_id="test-run")

    assert destination.exists()
    result = pl.read_parquet(destination)
    assert result["name"].to_list() == ["Ada", "Grace"]
    assert result["age"].to_list() == [30, 40]


def test_write_leaves_no_tmp_file_on_success(tmp_path: Path) -> None:
    destination = tmp_path / "out.parquet"
    sink = ParquetSink(destination, schema=_schema())
    frame = pl.DataFrame({"name": ["Ada"], "age": [30]}).lazy()

    sink.write(frame, run_id="test-run")

    assert not (tmp_path / "out.parquet.tmp").exists()


def test_schema_mismatch_raises_and_writes_nothing(tmp_path: Path) -> None:
    destination = tmp_path / "out.parquet"
    sink = ParquetSink(destination, schema=_schema())
    frame = pl.DataFrame({"name": ["Ada"], "wrong_column": [1]}).lazy()

    with pytest.raises(SinkSchemaError):
        sink.write(frame, run_id="test-run")

    assert not destination.exists()


def test_write_failure_leaves_no_destination_or_tmp_file(tmp_path: Path) -> None:
    # A destination inside a directory that doesn't exist triggers a real
    # OSError during write_parquet, exercising the cleanup path.
    destination = tmp_path / "does_not_exist" / "out.parquet"
    sink = ParquetSink(destination, schema=_schema())
    frame = pl.DataFrame({"name": ["Ada"], "age": [30]}).lazy()

    with pytest.raises(SinkWriteError):
        sink.write(frame, run_id="test-run")

    assert not destination.exists()
    assert not destination.with_suffix(".parquet.tmp").exists()


def test_sink_id_is_the_destination_path(tmp_path: Path) -> None:
    destination = tmp_path / "out.parquet"
    sink = ParquetSink(destination, schema=_schema())
    assert sink.sink_id == str(destination)


def test_compression_is_configurable(tmp_path: Path) -> None:
    destination = tmp_path / "out.parquet"
    sink = ParquetSink(destination, schema=_schema(), compression="zstd")
    frame = pl.DataFrame({"name": ["Ada"], "age": [30]}).lazy()
    sink.write(frame, run_id="test-run")
    assert destination.exists()
