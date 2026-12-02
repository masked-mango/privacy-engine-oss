"""io/sources/database.py's DatabaseSource -- exercised against a REAL
SQLite database (a temp file, not mocked) for every behaviour that
doesn't require a Postgres-specific feature (PHASE_7_PLAN.md section 3).

Postgres is the documented production target (docs/adr/0040), but SQLite
is a real, embedded, DBAPI2-compliant database requiring no server
process -- exactly the properties that make it possible to verify
DatabaseSource's actual connect -> query -> execute -> verify-ordering
path for real in this environment, rather than only against a fake.
`schema=` support is Postgres-specific and is not exercised here (SQLite
has no comparable namespace) -- see test_database_source_postgres.py for
the real-Postgres-gated coverage of that path, skipped when no Postgres
is configured (mirroring tests/integration/test_vault_integration.py's
skip-not-fail pattern for infrastructure this environment may not have).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
import sqlalchemy as sa

from privacy_engine.core.errors import ConfigurationError, OrderingKeyNotUniqueError
from privacy_engine.core.models import FieldDType
from privacy_engine.io.sources._database_config import DatabaseSourceConfig, FilterCondition
from privacy_engine.io.sources.database import DatabaseSource

_CONNECTION_NAME = "test_claims_db"


@pytest.fixture
def sqlite_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> sa.Engine:
    db_path = tmp_path / "test.db"
    engine = sa.create_engine(f"sqlite:///{db_path}")
    metadata = sa.MetaData()
    table = sa.Table(
        "claims",
        metadata,
        sa.Column("claim_id", sa.Integer),
        sa.Column("status", sa.String),
        sa.Column("amount", sa.Float),
        sa.Column("filed_at", sa.Date),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            sa.insert(table),
            [
                {
                    "claim_id": 3,
                    "status": "active",
                    "amount": 100.0,
                    "filed_at": dt.date(2026, 1, 3),
                },
                {
                    "claim_id": 1,
                    "status": "closed",
                    "amount": 200.0,
                    "filed_at": dt.date(2026, 1, 1),
                },
                {
                    "claim_id": 2,
                    "status": "active",
                    "amount": 300.0,
                    "filed_at": dt.date(2026, 1, 2),
                },
            ],
        )

    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )
    return engine


def _config(**overrides: object) -> DatabaseSourceConfig:
    defaults: dict[str, object] = {
        "database": _CONNECTION_NAME,
        "table": "claims",
        "columns": ["claim_id", "status", "amount", "filed_at"],
        "ordering_key": ["claim_id"],
    }
    defaults.update(overrides)
    return DatabaseSourceConfig(**defaults)  # type: ignore[arg-type]


def test_read_schema_reflects_real_column_types(sqlite_db: sa.Engine) -> None:
    source = DatabaseSource(_config())
    fields = source.read_schema()

    by_name = {f.name: f for f in fields}
    assert by_name["claim_id"].dtype == FieldDType.INTEGER
    assert by_name["status"].dtype == FieldDType.STRING
    assert by_name["amount"].dtype == FieldDType.FLOAT
    assert by_name["filed_at"].dtype == FieldDType.DATE
    assert [f.position for f in fields] == [0, 1, 2, 3]


def test_read_schema_raises_when_a_declared_column_does_not_exist(sqlite_db: sa.Engine) -> None:
    from privacy_engine.core.errors import SourceError

    config = _config(columns=["claim_id", "nonexistent_column"], ordering_key=["claim_id"])
    source = DatabaseSource(config)
    with pytest.raises(SourceError, match="not found in the reflected table"):
        source.read_schema()


def test_read_returns_rows_in_the_declared_total_order(sqlite_db: sa.Engine) -> None:
    source = DatabaseSource(_config())
    df = source.read().collect()

    assert df["claim_id"].to_list() == [1, 2, 3]  # inserted as 3, 1, 2 -- ORDER BY proves itself


def test_read_applies_a_structured_filter(sqlite_db: sa.Engine) -> None:
    config = _config(filters=[FilterCondition(column="status", operator="eq", value="active")])
    source = DatabaseSource(config)
    df = source.read().collect()

    assert sorted(df["claim_id"].to_list()) == [2, 3]
    assert set(df["status"].to_list()) == {"active"}


def test_read_applies_an_in_filter(sqlite_db: sa.Engine) -> None:
    config = _config(filters=[FilterCondition(column="claim_id", operator="in", value=[1, 3])])
    source = DatabaseSource(config)
    df = source.read().collect()

    assert sorted(df["claim_id"].to_list()) == [1, 3]


def test_read_applies_a_comparison_filter(sqlite_db: sa.Engine) -> None:
    # amount: claim 1 = 200.0, claim 2 = 300.0, claim 3 = 100.0 -- > 150.0 keeps 1 and 2.
    config = _config(filters=[FilterCondition(column="amount", operator="gt", value=150.0)])
    source = DatabaseSource(config)
    df = source.read().collect()

    assert sorted(df["claim_id"].to_list()) == [1, 2]


def test_read_with_a_composite_ordering_key(sqlite_db: sa.Engine) -> None:
    config = _config(ordering_key=["status", "claim_id"])
    source = DatabaseSource(config)
    df = source.read().collect()

    assert df["claim_id"].to_list() == [2, 3, 1]  # active(2,3) before closed(1), each asc


def test_read_raises_when_ordering_key_is_not_actually_unique(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exact determinism trap PHASE_7_PLAN.md section 3 names: a
    declared ordering_key that is NOT unique across the real returned
    rows must abort, not silently produce nondeterministic order."""
    db_path = tmp_path / "dup.db"
    engine = sa.create_engine(f"sqlite:///{db_path}")
    metadata = sa.MetaData()
    table = sa.Table(
        "claims", metadata, sa.Column("status", sa.String), sa.Column("claim_id", sa.Integer)
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            sa.insert(table),
            [{"status": "active", "claim_id": 1}, {"status": "active", "claim_id": 2}],
        )
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )

    config = _config(columns=["status", "claim_id"], ordering_key=["status"])
    source = DatabaseSource(config)

    with pytest.raises(OrderingKeyNotUniqueError, match=r"\['status'\]"):
        source.read()


def test_read_raises_when_ordering_key_contains_a_null(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "nulls.db"
    engine = sa.create_engine(f"sqlite:///{db_path}")
    metadata = sa.MetaData()
    table = sa.Table("claims", metadata, sa.Column("claim_id", sa.Integer))
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(sa.insert(table), [{"claim_id": 1}, {"claim_id": None}])
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )

    config = _config(columns=["claim_id"], ordering_key=["claim_id"])
    source = DatabaseSource(config)

    with pytest.raises(OrderingKeyNotUniqueError, match="null"):
        source.read()


def test_missing_credentials_raise_configuration_error(
    sqlite_db: sa.Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", raising=False)
    with pytest.raises(ConfigurationError, match="PRIVACY_ENGINE_DATABASE_URL"):
        DatabaseSource(_config())


def test_source_id_never_contains_the_connection_url(sqlite_db: sa.Engine, tmp_path: Path) -> None:
    source = DatabaseSource(_config())
    assert str(tmp_path) not in source.source_id
    assert "sqlite://" not in source.source_id
    assert source.source_id == "database:test_claims_db/claims"


def test_two_reads_are_deterministically_identical(sqlite_db: sa.Engine) -> None:
    source = DatabaseSource(_config())
    first = source.read().collect()
    second = source.read().collect()
    assert first.to_dicts() == second.to_dicts()


def test_empty_result_set_is_not_an_ordering_key_violation(sqlite_db: sa.Engine) -> None:
    """Zero rows trivially satisfy "unique" -- there is nothing to
    collide, and _verify_ordering_key_unique's own null check must not
    misfire against an empty frame either."""
    config = _config(filters=[FilterCondition(column="status", operator="eq", value="nonexistent")])
    source = DatabaseSource(config)
    df = source.read().collect()
    assert df.height == 0


def test_engine_creation_failure_raises_source_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", "not-a-valid-url-at-all"
    )
    from privacy_engine.core.errors import SourceError

    with pytest.raises(SourceError, match="could not create database engine"):
        DatabaseSource(_config())


def test_read_schema_on_a_nonexistent_table_raises_source_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privacy_engine.core.errors import SourceError

    db_path = tmp_path / "empty.db"
    sa.create_engine(f"sqlite:///{db_path}").connect().close()  # creates an empty db file
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )

    source = DatabaseSource(_config())
    with pytest.raises(SourceError, match="could not read table schema"):
        source.read_schema()


def test_read_on_a_nonexistent_table_raises_source_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privacy_engine.core.errors import SourceError

    db_path = tmp_path / "empty.db"
    sa.create_engine(f"sqlite:///{db_path}").connect().close()
    monkeypatch.setenv(
        f"PRIVACY_ENGINE_DATABASE_URL__{_CONNECTION_NAME.upper()}", f"sqlite:///{db_path}"
    )

    source = DatabaseSource(_config())
    with pytest.raises(SourceError, match="could not execute query"):
        source.read()
