"""canonical_config() -- PHASE_2_PLAN.md section 1.4. Every case listed
in the plan's section 10 verification checklist, reproduced literally."""

from __future__ import annotations

import datetime as dt

import pytest

from privacy_engine.core.errors import PolicyError
from privacy_engine.policy._canonical import canonical_config


def test_key_order_is_irrelevant() -> None:
    a = canonical_config({"a": 1, "b": 2})
    b = canonical_config({"b": 2, "a": 1})
    assert a == b


def test_list_order_is_significant() -> None:
    a = canonical_config({"breaks": [0, 10, 20]})
    b = canonical_config({"breaks": [20, 10, 0]})
    assert a != b


def test_bool_is_not_int() -> None:
    a = canonical_config({"strict": True})
    b = canonical_config({"strict": 1})
    assert a != b


def test_int_is_not_float() -> None:
    a = canonical_config({"x": 5})
    b = canonical_config({"x": 5.0})
    assert a != b


def test_no_float_tolerance_even_one_ulp_apart() -> None:
    a = canonical_config({"x": 1.0})
    b = canonical_config({"x": 1.0 + 2**-52})  # one ULP above 1.0
    assert a != b


def test_nested_dicts_and_lists() -> None:
    a = canonical_config({"outer": {"b": [1, 2], "a": {"z": 1, "y": 2}}})
    b = canonical_config({"outer": {"a": {"y": 2, "z": 1}, "b": [1, 2]}})
    assert a == b


def test_none_is_stable_and_distinct_from_other_scalars() -> None:
    assert canonical_config({"x": None}) == canonical_config({"x": None})
    assert canonical_config({"x": None}) != canonical_config({"x": "None"})


def test_date_and_datetime_are_distinct() -> None:
    a = canonical_config({"x": dt.date(2026, 1, 1)})
    b = canonical_config({"x": dt.datetime(2026, 1, 1, 0, 0, 0)})
    assert a != b


def test_equal_configs_produce_equal_canonical_strings() -> None:
    a = canonical_config({"breaks": [1, 2, 3], "granularity": "month", "strict": False})
    b = canonical_config({"strict": False, "granularity": "month", "breaks": [1, 2, 3]})
    assert a == b


def test_unsupported_scalar_type_raises_policy_error() -> None:
    with pytest.raises(PolicyError):
        canonical_config({"x": {1, 2, 3}})  # a set is not a permitted type


def test_unsupported_type_nested_inside_a_list_raises() -> None:
    with pytest.raises(PolicyError):
        canonical_config({"x": [1, 2, object()]})
