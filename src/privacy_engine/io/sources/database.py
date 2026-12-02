"""Source protocol implementation for a structured database connection --
PHASE_7_PLAN.md section 3.

Two distinct query paths, deliberately not one:

- read_schema() reflects the table's REAL, database-declared column types
  via SQLAlchemy's autoload (a catalog/information_schema lookup, no data
  row read at all) -- cheaper than running the real query, and avoids a
  real pitfall found while building this: `SELECT ... LIMIT 0` against a
  row-based driver returns zero rows with every dtype inferred as Null,
  which is useless for schema reporting. Reflection sidesteps the problem
  entirely rather than working around it.
- read() builds the actual SELECT (columns, structured WHERE, a total
  ORDER BY) via SQLAlchemy Core's expression language -- Table/Column/
  select(), never a hand-built SQL string -- so identifier quoting and
  value parameterisation are both delegated to SQLAlchemy's own compiler
  rather than reimplemented here. After the query returns, the declared
  ordering_key's uniqueness is verified against the REAL rows this run
  returned (never merely trusted from the declaration) -- CLAUDE.md
  section 4's determinism requirement, and the specific trap
  PHASE_7_PLAN.md section 3 names: a query with no guaranteed total  # noqa: claim-reviewed
  order makes the golden test flaky in a way that looks like an
  unrelated regression.

**Never logs the query.** No code path here calls a query's
`literal_binds=True` compilation (which would render filter VALUES
directly into the SQL text) or otherwise stringifies filter values for
any log line or exception message this module constructs itself.
Residual risk not eliminated: an underlying database driver's OWN
exception message can embed a value (e.g. a constraint-violation error
quoting the offending row) -- wrapped here exactly as
vault/config.py's VaultConnectionError already accepts the same residual
risk from hvac's own exceptions, not a new, stronger bar this module
invents alone.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import cast

import polars as pl
import sqlalchemy as sa

from privacy_engine.config.keys import resolve_database_url
from privacy_engine.core.errors import OrderingKeyNotUniqueError, SourceError
from privacy_engine.core.models import Field
from privacy_engine.io.sources._database_config import (
    DatabaseSourceConfig,
    FilterCondition,
    FilterOperator,
)
from privacy_engine.io.sources._sqlalchemy_dtype import to_field_dtype

_OperatorApplicator = Callable[[sa.ColumnElement[object], object], sa.ColumnElement[bool]]

_OPERATOR_APPLICATORS: dict[FilterOperator, _OperatorApplicator] = {
    FilterOperator.EQ: lambda col, val: col == val,
    FilterOperator.NE: lambda col, val: col != val,
    FilterOperator.GT: lambda col, val: col > val,
    FilterOperator.GTE: lambda col, val: col >= val,
    FilterOperator.LT: lambda col, val: col < val,
    FilterOperator.LTE: lambda col, val: col <= val,
    # val is validated as a list at the pydantic layer (_database_config.py's
    # FilterCondition._in_operator_requires_a_list) before this is ever
    # reached -- the cast documents that pre-condition rather than
    # re-checking it, since _OperatorApplicator's own signature is
    # deliberately generic (object) across all seven operators.
    FilterOperator.IN: lambda col, val: col.in_(cast(list[object], val)),
}
"""Closed set, matching FilterOperator's own enum exactly -- a filter
condition can only ever compile to one of these seven comparisons, never
an arbitrary SQL fragment."""


class DatabaseSource:
    def __init__(self, config: DatabaseSourceConfig) -> None:
        self._config = config
        url = resolve_database_url(config.database)
        try:
            self._engine = sa.create_engine(url)
        except Exception as exc:  # noqa: BLE001 -- SQLAlchemy raises various concrete exceptions
            raise SourceError(self.source_id, f"could not create database engine: {exc}") from exc

    @property
    def source_id(self) -> str:
        """Never the connection URL (which embeds a password) -- only the
        logical connection name and the table being read, the same
        "identifiers are fine to log, values and secrets are not"
        distinction the rest of this module draws."""
        schema_part = f"{self._config.schema_name}." if self._config.schema_name else ""
        return f"database:{self._config.database}/{schema_part}{self._config.table}"

    def _build_filter(self, table: sa.Table, condition: FilterCondition) -> sa.ColumnElement[bool]:
        column = table.c[condition.column]
        applicator = _OPERATOR_APPLICATORS[condition.operator]
        result: sa.ColumnElement[bool] = applicator(column, condition.value)
        return result

    def read_schema(self) -> list[Field]:
        metadata = sa.MetaData()
        try:
            table = sa.Table(
                self._config.table,
                metadata,
                schema=self._config.schema_name,
                autoload_with=self._engine,
            )
        except Exception as exc:  # noqa: BLE001
            raise SourceError(self.source_id, f"could not read table schema: {exc}") from exc

        fields: list[Field] = []
        for i, name in enumerate(self._config.columns):
            if name not in table.columns:
                raise SourceError(
                    self.source_id, f"declared column {name!r} not found in the reflected table"
                )
            fields.append(
                Field(name=name, dtype=to_field_dtype(table.columns[name].type), position=i)
            )
        return fields

    def read(self) -> pl.LazyFrame:
        metadata = sa.MetaData()
        table = sa.Table(
            self._config.table,
            metadata,
            *[sa.Column(name) for name in self._config.columns],
            schema=self._config.schema_name,
        )
        query = sa.select(*[table.c[name] for name in self._config.columns])
        for condition in self._config.filters:
            query = query.where(self._build_filter(table, condition))
        query = query.order_by(*[table.c[name].asc() for name in self._config.ordering_key])

        try:
            with self._engine.connect() as connection:
                df = pl.read_database(query, connection)
        except Exception as exc:  # noqa: BLE001
            raise SourceError(self.source_id, f"could not execute query: {exc}") from exc

        _verify_ordering_key_unique(df, self._config.ordering_key)
        return df.lazy()


def _verify_ordering_key_unique(df: pl.DataFrame, ordering_key: list[str]) -> None:
    """CLAUDE.md section 4 / PHASE_7_PLAN.md section 3: checked against
    the real rows THIS run returned -- `n_unique == height` over the
    ordering columns of the returned frame, not a separate
    COUNT(DISTINCT ...) round-trip against the table (cheaper, and
    validates the actual data this run will process rather than a
    declared table constraint that may not exist or may be stale).

    A null in any ordering_key column is treated as an immediate
    violation, never as "one more unique value": two different rows both
    carrying NULL in the ordering key are NOT distinguishable by it, so
    counting NULL as a single successfully-unique bucket would let a
    genuinely ambiguous ordering silently pass this check.
    """
    if df.height == 0:
        return
    null_counts = df.select(ordering_key).null_count()
    if any(null_counts.row(0)):
        raise OrderingKeyNotUniqueError(
            ordering_key=ordering_key,
            row_count=df.height,
            reason="one or more ordering_key columns contain a null value",
        )
    unique_count = df.select(ordering_key).n_unique()
    if unique_count != df.height:
        raise OrderingKeyNotUniqueError(
            ordering_key=ordering_key, row_count=df.height, unique_count=unique_count
        )
