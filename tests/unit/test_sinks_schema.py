import polars as pl
import pytest

from privacy_engine.core.errors import SinkSchemaError
from privacy_engine.core.models import Field, FieldDType
from privacy_engine.io.sinks._schema import expected_column_order, validate_schema


def _field(name: str, position: int) -> Field:
    return Field(name=name, dtype=FieldDType.STRING, position=position)


def test_expected_column_order_is_sorted_by_position() -> None:
    schema = [_field("b", 1), _field("a", 0), _field("c", 2)]
    assert expected_column_order(schema) == ["a", "b", "c"]


def test_validate_schema_passes_for_matching_frame() -> None:
    schema = [_field("a", 0), _field("b", 1)]
    frame = pl.DataFrame({"a": [1], "b": [2]})
    validate_schema(frame, schema)  # no raise


def test_validate_schema_raises_for_mismatched_columns() -> None:
    schema = [_field("a", 0), _field("b", 1)]
    frame = pl.DataFrame({"a": [1], "c": [2]})
    with pytest.raises(SinkSchemaError) as exc_info:
        validate_schema(frame, schema)
    assert exc_info.value.expected == ["a", "b"]
    assert exc_info.value.actual == ["a", "c"]


def test_validate_schema_raises_for_wrong_order() -> None:
    schema = [_field("a", 0), _field("b", 1)]
    frame = pl.DataFrame({"b": [2], "a": [1]})
    with pytest.raises(SinkSchemaError):
        validate_schema(frame, schema)
