"""io/sources/_database_config.py -- DatabaseSourceConfig, FilterCondition,
and load_database_source_config (PHASE_7_PLAN.md section 3)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from privacy_engine.core.errors import DatabaseSourceConfigError
from privacy_engine.io.sources._database_config import (
    DatabaseSourceConfig,
    FilterCondition,
    load_database_source_config,
)

_VALID_YAML = """
database: claims_db
schema: public
table: claims
columns: [claim_id, status, amount]
ordering_key: [claim_id]
filters:
  - column: status
    operator: eq
    value: active
"""


def test_load_database_source_config_parses_a_valid_file(tmp_path: Path) -> None:
    path = tmp_path / "source.yaml"
    path.write_text(_VALID_YAML)

    config = load_database_source_config(path)

    assert config.database == "claims_db"
    assert config.schema_name == "public"
    assert config.table == "claims"
    assert config.columns == ["claim_id", "status", "amount"]
    assert config.ordering_key == ["claim_id"]
    assert len(config.filters) == 1
    assert config.filters[0].column == "status"
    assert config.filters[0].value == "active"


def test_schema_is_optional(tmp_path: Path) -> None:
    path = tmp_path / "source.yaml"
    path.write_text("database: db\ntable: t\ncolumns: [x]\nordering_key: [x]\n")
    config = load_database_source_config(path)
    assert config.schema_name is None


def test_filters_default_to_empty(tmp_path: Path) -> None:
    path = tmp_path / "source.yaml"
    path.write_text("database: db\ntable: t\ncolumns: [x]\nordering_key: [x]\n")
    config = load_database_source_config(path)
    assert config.filters == []


def test_load_raises_on_unreadable_file(tmp_path: Path) -> None:
    with pytest.raises(DatabaseSourceConfigError, match="could not read file"):
        load_database_source_config(tmp_path / "does-not-exist.yaml")


def test_load_raises_on_malformed_yaml(tmp_path: Path) -> None:
    path = tmp_path / "source.yaml"
    path.write_text("not: [valid, yaml")
    with pytest.raises(DatabaseSourceConfigError, match="malformed YAML"):
        load_database_source_config(path)


def test_load_raises_when_top_level_is_not_a_mapping(tmp_path: Path) -> None:
    path = tmp_path / "source.yaml"
    path.write_text("- just\n- a\n- list\n")
    with pytest.raises(DatabaseSourceConfigError, match="must contain a YAML mapping"):
        load_database_source_config(path)


def test_load_raises_on_schema_invalid_content(tmp_path: Path) -> None:
    """Well-formed YAML, but missing required fields -- the
    ValidationError -> DatabaseSourceConfigError translation path,
    distinct from malformed-YAML and not-a-mapping above."""
    path = tmp_path / "source.yaml"
    path.write_text("database: db\ntable: t\n")  # missing columns, ordering_key
    with pytest.raises(DatabaseSourceConfigError):
        load_database_source_config(path)


@pytest.mark.parametrize(
    "bad_table",
    ["claims; DROP TABLE users", "claims table", "1claims", "claims.other", 'claims"'],
)
def test_table_identifier_is_validated(bad_table: str) -> None:
    with pytest.raises(ValidationError, match="not a valid identifier"):
        DatabaseSourceConfig(database="db", table=bad_table, columns=["x"], ordering_key=["x"])


@pytest.mark.parametrize("bad_column", ["a b", "a;b", "a--b", ""])
def test_column_identifiers_are_validated(bad_column: str) -> None:
    with pytest.raises(ValidationError, match="not a valid identifier"):
        DatabaseSourceConfig(database="db", table="t", columns=[bad_column], ordering_key=["x"])


def test_schema_identifier_is_validated() -> None:
    with pytest.raises(ValidationError, match="not a valid identifier"):
        DatabaseSourceConfig(
            database="db",
            table="t",
            schema="bad schema",  # type: ignore[call-arg]
            columns=["x"],
            ordering_key=["x"],
        )


def test_columns_must_not_be_empty() -> None:
    with pytest.raises(ValidationError, match="at least one column"):
        DatabaseSourceConfig(database="db", table="t", columns=[], ordering_key=[])


def test_columns_must_not_repeat() -> None:
    with pytest.raises(ValidationError, match="not repeat"):
        DatabaseSourceConfig(database="db", table="t", columns=["x", "x"], ordering_key=["x"])


def test_ordering_key_must_not_be_empty() -> None:
    with pytest.raises(ValidationError, match="ordering_key must declare"):
        DatabaseSourceConfig(database="db", table="t", columns=["x"], ordering_key=[])


def test_ordering_key_must_be_a_subset_of_columns() -> None:
    with pytest.raises(ValidationError, match="not in columns"):
        DatabaseSourceConfig(database="db", table="t", columns=["x", "y"], ordering_key=["x", "z"])


def test_ordering_key_may_be_a_proper_subset_of_columns() -> None:
    config = DatabaseSourceConfig(
        database="db", table="t", columns=["x", "y", "z"], ordering_key=["x", "y"]
    )
    assert config.ordering_key == ["x", "y"]


def test_in_operator_requires_a_list_value() -> None:
    with pytest.raises(ValidationError, match="requires value to be a list"):
        FilterCondition(column="status", operator="in", value="active")


def test_in_operator_accepts_a_list_value() -> None:
    condition = FilterCondition(column="status", operator="in", value=["active", "pending"])
    assert condition.value == ["active", "pending"]


def test_unknown_operator_is_rejected() -> None:
    with pytest.raises(ValidationError):
        FilterCondition(column="status", operator="startswith", value="a")


def test_filter_column_identifier_is_validated() -> None:
    with pytest.raises(ValidationError, match="not a valid identifier"):
        FilterCondition(column="bad column", operator="eq", value="x")


def test_filter_column_must_be_a_subset_of_columns() -> None:
    with pytest.raises(ValidationError, match="filter column"):
        DatabaseSourceConfig(
            database="db",
            table="t",
            columns=["x"],
            ordering_key=["x"],
            filters=[FilterCondition(column="not_selected", operator="eq", value="1")],
        )


def test_filter_column_may_reference_a_selected_column() -> None:
    config = DatabaseSourceConfig(
        database="db",
        table="t",
        columns=["x", "y"],
        ordering_key=["x"],
        filters=[FilterCondition(column="y", operator="eq", value="1")],
    )
    assert config.filters[0].column == "y"
