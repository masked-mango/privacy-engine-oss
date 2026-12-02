"""The real-Postgres counterpart to test_database_source.py -- exercises
DatabaseSource against an actual PostgreSQL server rather than SQLite,
specifically to cover the one feature SQLite has no equivalent for:
`schema=` (a real Postgres schema/namespace, not merely a config field).

Skipped (not failed) when PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES is
not set -- mirrors tests/integration/test_vault_integration.py's exact
pattern for infrastructure this environment may not have. This file was
authored and could not be run in an environment with no local or
reachable PostgreSQL server (docs/adr/0040) -- the moment a real one is
available (`PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES=postgresql+psycopg://...`),
this suite becomes real, executed verification of the production target,
exactly as test_database_source.py already is for SQLite.

Never run against a database holding real data: it creates and drops a
schema.
"""

from __future__ import annotations

import os
import uuid

import pytest
import sqlalchemy as sa

from privacy_engine.io.sources._database_config import DatabaseSourceConfig
from privacy_engine.io.sources.database import DatabaseSource

_ENV_VAR = "PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES"
_postgres_configured = bool(os.environ.get(_ENV_VAR))
pytestmark = pytest.mark.skipif(
    not _postgres_configured,
    reason=f"requires a real PostgreSQL server: set {_ENV_VAR} to a "
    "postgresql+psycopg:// URL (docs/adr/0040)",
)


@pytest.fixture
def postgres_schema_and_table(monkeypatch: pytest.MonkeyPatch) -> str:
    url = os.environ[_ENV_VAR]
    monkeypatch.setenv("PRIVACY_ENGINE_DATABASE_URL__TEST_PG_CONN", url)
    schema_name = f"privacy_engine_test_{uuid.uuid4().hex[:12]}"

    engine = sa.create_engine(url)
    with engine.begin() as conn:
        conn.execute(sa.text(f'CREATE SCHEMA "{schema_name}"'))

    metadata = sa.MetaData(schema=schema_name)
    table = sa.Table(
        "claims",
        metadata,
        sa.Column("claim_id", sa.Integer),
        sa.Column("status", sa.String),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            sa.insert(table),
            [{"claim_id": 2, "status": "active"}, {"claim_id": 1, "status": "closed"}],
        )

    yield schema_name

    with engine.begin() as conn:
        conn.execute(sa.text(f'DROP SCHEMA "{schema_name}" CASCADE'))
    engine.dispose()


def test_real_postgres_schema_scoped_read_returns_ordered_rows(
    postgres_schema_and_table: str,
) -> None:
    config = DatabaseSourceConfig(
        database="test_pg_conn",
        schema=postgres_schema_and_table,  # type: ignore[call-arg]
        table="claims",
        columns=["claim_id", "status"],
        ordering_key=["claim_id"],
    )
    source = DatabaseSource(config)

    df = source.read().collect()
    assert df["claim_id"].to_list() == [1, 2]


def test_real_postgres_read_schema_reflects_the_real_schema(
    postgres_schema_and_table: str,
) -> None:
    from privacy_engine.core.models import FieldDType

    config = DatabaseSourceConfig(
        database="test_pg_conn",
        schema=postgres_schema_and_table,  # type: ignore[call-arg]
        table="claims",
        columns=["claim_id", "status"],
        ordering_key=["claim_id"],
    )
    source = DatabaseSource(config)

    fields = source.read_schema()
    by_name = {f.name: f for f in fields}
    assert by_name["claim_id"].dtype == FieldDType.INTEGER
    assert by_name["status"].dtype == FieldDType.STRING
