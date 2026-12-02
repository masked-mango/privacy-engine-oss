from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.errors import SourceError
from privacy_engine.core.models import FieldDType
from privacy_engine.io.sources.csv import CsvSource


@pytest.fixture
def csv_path(tmp_path: Path) -> Path:
    df = pl.DataFrame(
        {
            "name": ["Ada", "Grace"],
            "age": [30, 40],
            "salary": [50000.0, 60000.0],
            "active": [True, False],
        }
    )
    path = tmp_path / "fixture.csv"
    df.write_csv(path)
    return path


def test_read_schema_returns_expected_fields_in_position_order(csv_path: Path) -> None:
    source = CsvSource(csv_path)
    fields = source.read_schema()
    assert [f.name for f in fields] == ["name", "age", "salary", "active"]
    assert [f.position for f in fields] == [0, 1, 2, 3]
    by_name = {f.name: f for f in fields}
    assert by_name["name"].dtype == FieldDType.STRING
    assert by_name["age"].dtype == FieldDType.INTEGER
    assert by_name["salary"].dtype == FieldDType.FLOAT
    assert by_name["active"].dtype == FieldDType.BOOLEAN


def test_source_id_is_the_file_path(csv_path: Path) -> None:
    source = CsvSource(csv_path)
    assert source.source_id == str(csv_path)


def test_read_returns_a_lazyframe_matching_the_schema(csv_path: Path) -> None:
    source = CsvSource(csv_path)
    lazy = source.read()
    assert isinstance(lazy, pl.LazyFrame)
    assert lazy.collect_schema().names() == ["name", "age", "salary", "active"]


def test_missing_file_raises_source_error(tmp_path: Path) -> None:
    with pytest.raises(SourceError):
        CsvSource(tmp_path / "does_not_exist.csv").read_schema()
