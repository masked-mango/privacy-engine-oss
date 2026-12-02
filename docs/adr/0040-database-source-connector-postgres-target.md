# 0040 — Database source connector: structured config, SQLAlchemy Core, Postgres target

## Context

`PHASE_7_PLAN.md` §3 asks for a second source connector (current: CSV,
Parquet), targeting a database, with two hard constraints stated up
front: never arbitrary SQL (structured config only), and a real
determinism trap — a SQL query without a total, verified `ORDER BY` has
no guaranteed row order between runs, silently breaking `CLAUDE.md` §4's
byte-identical-output requirement in a way that looks like an unrelated
regression. §7's remaining open decision — which database — was resolved
to **PostgreSQL** by the user.

## Decision 1 — SQLAlchemy Core, not raw psycopg + hand-built SQL strings

`io/sources/database.py` builds every query via SQLAlchemy Core's
expression language (`Table`, `Column`, `select()`, `.where()`,
`.order_by()`) — never string concatenation. This does more than satisfy
"never arbitrary SQL": it delegates identifier quoting and value
parameterisation to a well-tested compiler rather than reimplementing
either. A hand-rolled "validate then string-interpolate" approach was
considered and rejected — SQLAlchemy's compiler already closes the
identifier-injection surface completely; this project's own defence in
depth (`_IDENTIFIER_RE`, `_database_config.py`) sits on top of that as a
second, independent check, not as the sole mitigation.

**Consequence, deliberately accepted**: `sqlalchemy` (`^2.0.52`) and
`psycopg[binary]` (`^3.3.4`) are new runtime dependencies. Justification:
the brief names a database connector explicitly; SQLAlchemy is the
de facto standard cross-database abstraction for Python, and `psycopg` is
the modern (v3), actively maintained PostgreSQL driver. Both ship their
own `py.typed` marker (no mypy stub override needed).

## Decision 2 — SQLAlchemy Core (not raw psycopg alone) makes real, local testing possible without Postgres

This environment has no Docker and no local PostgreSQL server (confirmed
directly — `psql`/`pg_ctl`/`postgres` all absent, no `brew`). Building
directly against `psycopg` would have left the entire connect-query-
execute path untestable here except against fakes. Because SQLAlchemy
Core abstracts the connection and query-compilation layer, the exact same
`DatabaseSource` code path was verified for real against **SQLite**
(Python's stdlib `sqlite3`, zero external setup) —
`tests/integration/test_database_source.py`'s 16 tests are genuinely
executed, not mocked: real connect, real query compilation, real
`ORDER BY`/`WHERE` execution, real reflection-based schema read, real
ordering-key-uniqueness enforcement (including the null-value and
duplicate-value failure cases). `tests/integration/test_database_source_postgres.py`
covers the one feature SQLite has no equivalent for (`schema=`, a real
Postgres namespace) — written and structured exactly like
`test_vault_integration.py`'s skip-not-fail pattern, currently skipped
(no `PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES` configured), ready to
become real, executed verification the moment a Postgres server is
reachable.

**Status, updated**: both suites are now real, run, and green. The
SQLite-backed suite (16 tests) was verified in the same session this
connector was built. The Postgres-specific suite (2 tests) was verified
later, once a real Docker engine (Rancher Desktop) became available —
`docker run postgres:16-alpine`, `PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES`
pointed at it, both tests pass against a genuine Postgres server,
including `schema=` (the one feature SQLite has no equivalent for). This
is the same resolution `docs/adr/0035` §0 records for Docker itself: build
it correctly, test everything that can be tested for real at the time,
state exactly what remains unconfirmed rather than assume it — and come
back and actually confirm it the moment the missing infrastructure
arrives, rather than leaving the ADR's "unverified" status stale.

## Decision 3 — two query paths: reflection for schema, a bare Table for data

`read_schema()` uses SQLAlchemy's `autoload_with` reflection (a
catalog/`information_schema` lookup) to get the table's real,
database-declared column types — no data row is read at all.
`read()` builds a lightweight, non-reflected `Table` (bare `Column(name)`
entries, no type needed) and lets Polars infer dtypes from the actual
returned rows.

**Found empirically, not assumed**: an earlier design used `SELECT ...
LIMIT 0` for schema inspection (mirroring how `CsvSource`/`ParquetSource`
get a schema without full materialization). Verified against real SQLite:
every column came back typed `Null`, because Polars' row-based
(non-Arrow) database drivers infer dtype from actual returned values, and
zero rows means nothing to infer from. Reflection sidesteps the problem
entirely rather than working around it, and is strictly cheaper than
`LIMIT 0` besides (no query execution against the data table at all).

## Decision 4 — structured `filters`, a closed operator set, and a subset constraint filters share with `ordering_key`

`FilterCondition` is `{column, operator, value}` — `operator` restricted
to a seven-member closed enum (`eq`/`ne`/`gt`/`gte`/`lt`/`lte`/`in`), each
compiling to exactly one SQLAlchemy comparison
(`_OPERATOR_APPLICATORS`, `database.py`). `value` is always passed as a
bound parameter; it is never string-interpolated, and `IN`'s value is
validated as a list at the pydantic layer before it ever reaches query
construction.

**Found and fixed during verification, not assumed**: `filters` initially
had no constraint requiring a filter's `column` to be one of the
declared `columns`. Since `read()` builds its `Table` with only the
declared `columns`, a filter referencing anything else would have raised
a raw, unwrapped `KeyError` deep inside query construction — a real gap,
caught only because pursuing 100% coverage on `database.py` surfaced the
missing branch. Fixed by adding
`_filter_columns_are_a_subset_of_columns`, mirroring the identical
constraint `ordering_key` already had for the identical reason: fail
closed with a clear config error at load time, not an opaque exception
mid-query.

## Decision 5 — `ordering_key` uniqueness verified against the real returned rows, nulls treated as an immediate violation

`_verify_ordering_key_unique()` runs after every `read()`, checking
`n_unique(ordering_key) == height` over the actual DataFrame this run
produced — never a separate `COUNT(DISTINCT ...)` round-trip against a
possibly-stale table constraint, and never merely trusting the pack
author's own declaration. A genuine edge case, considered and closed
before it could bite: Polars' `n_unique()` counts a `NULL` in the
ordering key as one legitimate distinct value, which would let two
different rows *both* carrying `NULL` collapse into a single "unique"
bucket and silently pass this check even though their relative order is
genuinely undefined. `_verify_ordering_key_unique` checks for any null
in the ordering-key columns first and raises unconditionally if found,
never reaching the `n_unique` comparison in that case.

## Decision 6 — `database:` is a logical connection name, never a hostname; the URL lives only in the environment

`DatabaseSourceConfig.database` names an env var
(`config/keys.py`'s `resolve_database_url()`,
`PRIVACY_ENGINE_DATABASE_URL__<NAME>`), holding the *entire* SQLAlchemy
connection URL — host, port, real database name, user, password. No
infrastructure detail or credential ever lives in tracked YAML, mirroring
`resolve_hmac_key`'s exact separation between "which pack" (config) and
"what secret" (environment). Resolved once, fails loudly if absent —
`CLAUDE.md` §1 rule 3.

## Decision 7 — "never log the query," and its accepted residual risk

No code path in `database.py` calls a query's `literal_binds=True`
compilation (which would render filter *values* directly into loggable
SQL text) or otherwise stringifies a query for any log line or exception
message this module constructs itself. `source_id` never includes the
connection URL (verified directly:
`test_source_id_never_contains_the_connection_url`).

**Residual risk, stated rather than hidden**: an underlying database
driver's own exception message can itself embed a value (a constraint-
violation error quoting the offending row, for instance). This module
wraps such exceptions (`except Exception as exc: raise SourceError(...,
str(exc))`) exactly as `vault/config.py`'s `VaultConnectionError` already
accepts the identical residual risk from `hvac`'s own exceptions — not a
new, stronger bar invented here alone, but the same, already-accepted
precedent applied to a second third-party integration.

## Consequences

- New CLI surface: `--input-format database`, where `--input-path` then
  points at a database-source config file (never a data file) —
  `config/settings.py`'s `input_format` `Literal` extended to
  `"csv" | "parquet" | "database"`.
- `core/errors.py` gains `DatabaseSourceConfigError` (mirrors
  `FixtureConfigError`'s reason/path shape) and
  `OrderingKeyNotUniqueError` (a dedicated class, not a reused
  `SourceError`, since a determinism violation and an unreadable source
  are different failure modes an operator needs to distinguish at a
  glance).
- `io/sources/database.py` reaches 100% line/branch coverage;
  `_database_config.py` reaches 97% (the one uncovered line is a trivial
  `if v is None: return v` branch pydantic does not execute against a
  field's own default value).
- Full suite: 1,020 passed with real Vault (2 skipped, both
  Postgres-gated), six-package coverage gate at 97.22%, all 20
  architecture tests green, `ruff`/`mypy --strict` clean.

## Alternatives considered

- **Raw `psycopg` + manually validated/quoted SQL strings**, no
  SQLAlchemy. Rejected per Decisions 1 and 2 — reimplements identifier
  quoting the wrong way to trust (defence-in-depth on top of a real
  compiler is safer than defence-in-depth as the *only* mitigation), and
  would have made real, un-mocked testing in this environment impossible
  (no Postgres server reachable at all).
- **`pl.read_database_uri` (connectorx)** instead of a live SQLAlchemy
  connection. Rejected — `read_database_uri` takes a bare connection URI
  string, which would need to be constructed (and potentially error-
  logged) with the password embedded in cleartext; passing an already-
  open `Connection` object, as this design does, means the password
  string only ever exists inside `create_engine()`'s own internals, never
  handled or reconstructed by this module's own code.
- **Allowing a filter to reference a column outside the declared
  `columns` (SQL permits filtering on more than you select).** Considered
  — a real, common pattern — but rejected for this first version:
  supporting it would require adding filter-only columns to the
  constructed `Table` while excluding them from the final `SELECT` list,
  extra complexity `PHASE_7_PLAN.md` §3 does not ask for. A pack that
  needs to filter on a column just declares it in `columns` too, the same
  constraint `ordering_key` already accepts.
