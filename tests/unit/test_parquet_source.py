import datetime
from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.errors import SourceError
from privacy_engine.core.models import FieldDType
from privacy_engine.io.sources.parquet import ParquetSource


@pytest.fixture
def parquet_path(tmp_path: Path) -> Path:
    df = pl.DataFrame(
        {
            "name": ["Ada", "Grace"],
            "age": [30, 40],
            "salary": [50000.0, 60000.0],
            "active": [True, False],
            "dob": [datetime.date(1990, 1, 1), datetime.date(1980, 6, 15)],
        }
    )
    path = tmp_path / "fixture.parquet"
    df.write_parquet(path)
    return path


def test_read_schema_returns_expected_fields_in_position_order(parquet_path: Path) -> None:
    source = ParquetSource(parquet_path)
    fields = source.read_schema()
    assert [f.name for f in fields] == ["name", "age", "salary", "active", "dob"]
    assert [f.position for f in fields] == [0, 1, 2, 3, 4]
    by_name = {f.name: f for f in fields}
    assert by_name["name"].dtype == FieldDType.STRING
    assert by_name["age"].dtype == FieldDType.INTEGER
    assert by_name["salary"].dtype == FieldDType.FLOAT
    assert by_name["active"].dtype == FieldDType.BOOLEAN
    assert by_name["dob"].dtype == FieldDType.DATE


def test_source_id_is_the_file_path(parquet_path: Path) -> None:
    source = ParquetSource(parquet_path)
    assert source.source_id == str(parquet_path)


def test_read_returns_a_lazyframe_matching_the_schema(parquet_path: Path) -> None:
    source = ParquetSource(parquet_path)
    lazy = source.read()
    assert isinstance(lazy, pl.LazyFrame)
    assert lazy.collect_schema().names() == ["name", "age", "salary", "active", "dob"]


def test_missing_file_raises_source_error(tmp_path: Path) -> None:
    with pytest.raises(SourceError):
        ParquetSource(tmp_path / "does_not_exist.parquet").read_schema()
