"""Maps SQLAlchemy's generic column types to the engine's own,
format-agnostic FieldDType.

Sibling to _polars_dtype.py -- same reasoning, different vocabulary to
bridge: core/ never imports a format/driver library directly (CLAUDE.md
section 3), so io/ is the only place that translates a database's own
type system into the engine's.

Matched against SQLAlchemy's generic type hierarchy
(sqlalchemy.types.TypeEngine subclasses), not any one dialect's concrete
types -- Integer/String/etc. are dialect-independent, so this mapping
holds for Postgres, SQLite, or any future backend SQLAlchemy supports
without a database-specific branch here (CLAUDE.md section 2's
domain-agnosticism instinct, applied to a database dialect instead of a
business domain).
"""

from __future__ import annotations

import sqlalchemy as sa

from privacy_engine.core.models import FieldDType


def to_field_dtype(sa_type: sa.types.TypeEngine[object]) -> FieldDType:
    if isinstance(sa_type, sa.types.Boolean):
        return FieldDType.BOOLEAN
    if isinstance(sa_type, sa.types.DateTime):
        return FieldDType.DATETIME
    if isinstance(sa_type, sa.types.Date):
        return FieldDType.DATE
    if isinstance(sa_type, sa.types.Integer):
        return FieldDType.INTEGER
    if isinstance(sa_type, sa.types.Numeric):
        return FieldDType.FLOAT
    if isinstance(sa_type, sa.types.String):
        return FieldDType.STRING
    return FieldDType.UNKNOWN
