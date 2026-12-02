"""Structured config for a database Source -- PHASE_7_PLAN.md section 3.

**Never arbitrary SQL.** The brief is explicit about why: an operator-
supplied `query: "SELECT ..."` string makes "never log the query"
unenforceable (the query IS user-authored text that may embed values
directly) and makes the total-ordering requirement section 3's own
determinism trap describes unenforceable too -- the engine cannot verify
an ORDER BY is present, let alone that it is unique, inside someone
else's SQL. Structured config collapses the input surface to a handful
of validated identifiers and a small, closed set of filter operators;
io/sources/database.py builds the actual query from these fields, never
from a string a pack author wrote.
"""

from __future__ import annotations

import re
from enum import Enum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from privacy_engine.core.errors import DatabaseSourceConfigError

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
"""Table/schema/column names, validated before ever reaching a query --
defence in depth alongside SQLAlchemy's own per-dialect identifier
quoting (database.py builds queries via SQLAlchemy Core's Table/Column/
select() constructs, never string concatenation), not a substitute for
it. Deliberately conservative: no dots, no quotes, no whitespace -- a
name that needs anything fancier than [A-Za-z_][A-Za-z0-9_]* is
vanishingly unlikely to be a real column/table name a pack author
intended, and rejecting it early gives a clear config error instead of a
confusing database-level one."""


def _validate_identifier(name: str, *, kind: str) -> str:
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"{kind} {name!r} is not a valid identifier")
    return name


class FilterOperator(str, Enum):
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"


class FilterCondition(BaseModel):
    """One structured WHERE condition -- never raw SQL text. `value` is
    always passed to the database as a bound parameter (database.py's
    query builder), never string-interpolated -- the identifier-quoting
    concern above and the value-parameterisation concern here are
    independent, and both matter: an identifier is validated-then-quoted,
    a value is always bound, never formatted into the query string."""

    model_config = ConfigDict(frozen=True)

    column: str
    operator: FilterOperator
    value: object

    @field_validator("column")
    @classmethod
    def _validate_column(cls, v: str) -> str:
        return _validate_identifier(v, kind="filter column")

    @model_validator(mode="after")
    def _in_operator_requires_a_list(self) -> FilterCondition:
        if self.operator is FilterOperator.IN and not isinstance(self.value, list):
            raise ValueError("operator 'in' requires value to be a list")
        return self


class DatabaseSourceConfig(BaseModel):
    """The full contents of one database source config file.

    `database` is a logical connection NAME, not a hostname -- it names
    the env var config/keys.py's resolve_database_url() reads
    (PRIVACY_ENGINE_DATABASE_URL__<NAME>), which holds the entire
    connection URL including host, port, real database name, user, and
    password. No infrastructure detail or credential lives in this file.
    """

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    database: str
    schema_name: str | None = Field(default=None, alias="schema")
    table: str
    columns: list[str]
    ordering_key: list[str]
    filters: list[FilterCondition] = Field(default_factory=list)

    @field_validator("table")
    @classmethod
    def _validate_table(cls, v: str) -> str:
        return _validate_identifier(v, kind="table")

    @field_validator("schema_name")
    @classmethod
    def _validate_schema_name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        return _validate_identifier(v, kind="schema")

    @field_validator("columns")
    @classmethod
    def _validate_columns(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("columns must declare at least one column")
        for name in v:
            _validate_identifier(name, kind="column")
        if len(set(v)) != len(v):
            raise ValueError("columns must not repeat a column name")
        return v

    @field_validator("ordering_key")
    @classmethod
    def _validate_ordering_key_not_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError(
                "ordering_key must declare at least one column -- CLAUDE.md section 4 "
                "requires a total ordering, and a SQL query with no ORDER BY at all "
                "has no guaranteed row order"  # noqa: claim-reviewed
            )
        return v

    @model_validator(mode="after")
    def _ordering_key_is_a_subset_of_columns(self) -> DatabaseSourceConfig:
        unknown = [c for c in self.ordering_key if c not in self.columns]
        if unknown:
            raise ValueError(
                f"ordering_key column(s) {unknown} are not in columns -- every ordering_key "
                "column must also be selected, so its uniqueness can be verified against "
                "the actual returned rows, not merely asserted"
            )
        return self

    @model_validator(mode="after")
    def _filter_columns_are_a_subset_of_columns(self) -> DatabaseSourceConfig:
        """database.py builds its SQLAlchemy Table with only `columns`
        (never a superset) -- a filter referencing a column outside that
        set would otherwise raise a raw, unwrapped KeyError deep inside
        query construction instead of a clear, fail-closed config error
        at load time. Filtering on a column not in the output is a real,
        common pattern in general, but this connector does not support it
        (yet) -- a pack that needs it declares the column in `columns`
        too, the same way ordering_key already must be a subset."""
        unknown = sorted({f.column for f in self.filters} - set(self.columns))
        if unknown:
            raise ValueError(
                f"filter column(s) {unknown} are not in columns -- a filter may only "
                "reference a column that is also selected"
            )
        return self


def load_database_source_config(path: Path) -> DatabaseSourceConfig:
    """Fails closed exactly like classify/taxonomy.py's load_taxonomy and
    synth/config.py's load_fixtures_config: an unreadable file, malformed
    YAML, or a schema-invalid mapping all raise DatabaseSourceConfigError
    rather than returning a partial or best-effort config."""
    try:
        raw = path.read_text()
    except OSError as exc:
        raise DatabaseSourceConfigError(f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise DatabaseSourceConfigError(f"malformed YAML: {exc}", path=str(path)) from exc

    if not isinstance(loaded, dict):
        raise DatabaseSourceConfigError(
            "database source file must contain a YAML mapping", path=str(path)
        )

    try:
        return DatabaseSourceConfig.model_validate(loaded)
    except ValidationError as exc:
        raise DatabaseSourceConfigError(str(exc), path=str(path)) from exc
