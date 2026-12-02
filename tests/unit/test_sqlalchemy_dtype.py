"""io/sources/_sqlalchemy_dtype.py -- SQLAlchemy generic type -> FieldDType
mapping (PHASE_7_PLAN.md section 3)."""

from __future__ import annotations

import sqlalchemy as sa

from privacy_engine.core.models import FieldDType
from privacy_engine.io.sources._sqlalchemy_dtype import to_field_dtype


def test_integer_maps_to_integer() -> None:
    assert to_field_dtype(sa.Integer()) == FieldDType.INTEGER
    assert to_field_dtype(sa.BigInteger()) == FieldDType.INTEGER
    assert to_field_dtype(sa.SmallInteger()) == FieldDType.INTEGER


def test_float_and_numeric_map_to_float() -> None:
    assert to_field_dtype(sa.Float()) == FieldDType.FLOAT
    assert to_field_dtype(sa.Numeric()) == FieldDType.FLOAT


def test_string_variants_map_to_string() -> None:
    assert to_field_dtype(sa.String()) == FieldDType.STRING
    assert to_field_dtype(sa.Text()) == FieldDType.STRING
    assert to_field_dtype(sa.Unicode()) == FieldDType.STRING


def test_boolean_maps_to_boolean() -> None:
    assert to_field_dtype(sa.Boolean()) == FieldDType.BOOLEAN


def test_date_maps_to_date() -> None:
    assert to_field_dtype(sa.Date()) == FieldDType.DATE


def test_datetime_maps_to_datetime() -> None:
    assert to_field_dtype(sa.DateTime()) == FieldDType.DATETIME


def test_unsupported_type_maps_to_unknown() -> None:
    assert to_field_dtype(sa.LargeBinary()) == FieldDType.UNKNOWN
    assert to_field_dtype(sa.PickleType()) == FieldDType.UNKNOWN
