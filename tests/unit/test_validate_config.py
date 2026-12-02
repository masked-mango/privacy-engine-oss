import pytest

from privacy_engine.validate._config import optional_int, require_bool, require_str_list


def test_require_bool_returns_the_value() -> None:
    assert require_bool({"x": True}, "x") is True
    assert require_bool({"x": False}, "x") is False


def test_require_bool_missing_key_raises() -> None:
    with pytest.raises(KeyError, match="missing required key 'x'"):
        require_bool({}, "x")


def test_require_bool_wrong_type_raises() -> None:
    with pytest.raises(TypeError, match="must be bool, got int"):
        require_bool({"x": 1}, "x")


def test_optional_int_missing_key_returns_none() -> None:
    assert optional_int({}, "x") is None


def test_optional_int_explicit_none_returns_none() -> None:
    assert optional_int({"x": None}, "x") is None


def test_optional_int_returns_the_value() -> None:
    assert optional_int({"x": 42}, "x") == 42


def test_optional_int_bool_rejected() -> None:
    """isinstance(True, int) is True in Python -- must not silently accept
    a bool where an int is expected (same class of bug ADR 0016's
    canonical_config guards against for policy config)."""
    with pytest.raises(TypeError, match="must be int, got bool"):
        optional_int({"x": True}, "x")


def test_optional_int_wrong_type_raises() -> None:
    with pytest.raises(TypeError, match="must be int, got str"):
        optional_int({"x": "42"}, "x")


def test_require_str_list_returns_the_value() -> None:
    assert require_str_list({"x": ["a", "b"]}, "x") == ["a", "b"]


def test_require_str_list_empty_list_returned() -> None:
    assert require_str_list({"x": []}, "x") == []


def test_require_str_list_missing_key_raises() -> None:
    with pytest.raises(KeyError, match="missing required key 'x'"):
        require_str_list({}, "x")


def test_require_str_list_not_a_list_raises() -> None:
    with pytest.raises(TypeError, match="must be list\\[str\\], got str"):
        require_str_list({"x": "a"}, "x")


def test_require_str_list_non_string_element_raises() -> None:
    with pytest.raises(TypeError, match=r"must be list\[str\], got list"):
        require_str_list({"x": ["a", 1]}, "x")
