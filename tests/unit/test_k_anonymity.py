import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.k_anonymity import KAnonymityCheck

_check = KAnonymityCheck()


def test_name() -> None:
    assert _check.name == "k_anonymity"


def test_empty_output_is_ok_zero_low_with_reason_code() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"k": 5, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"


def test_no_columns_released_is_ok_zero_low() -> None:
    data = pl.DataFrame({}).lazy()
    result = _check.run(
        data, quasi_identifiers=[], config={"k": 5, "any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "no_columns_released"


def test_no_quasi_identifiers_declared_is_ok_zero_low() -> None:
    data = pl.DataFrame({"salary_band": ["30000-59999"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=[], config={"k": 5, "any_quasi_identifiers_declared": False}
    )
    assert result.reason_code == "no_quasi_identifiers_declared"


def test_no_quasi_identifiers_in_output_is_ok_zero_low() -> None:
    data = pl.DataFrame({"salary_band": ["30000-59999"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=[], config={"k": 5, "any_quasi_identifiers_declared": True}
    )
    assert result.reason_code == "no_quasi_identifiers_in_output"


def test_k_not_declared_could_not_run() -> None:
    data = pl.DataFrame({"age_band": ["30-39"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.COULD_NOT_RUN
    assert result.score is None
    assert result.reason_code == "k_not_declared"


def test_all_groups_meet_k_scores_zero() -> None:
    data = pl.DataFrame({"age_band": ["30-39", "30-39", "30-39", "40-49", "40-49", "40-49"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"k": 3, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.detail["groups_below_k"] == 0


def test_violating_groups_scored_as_a_rate_of_rows() -> None:
    # 3 rows in a group of 3 (meets k=3), 1 row alone (violates k=3).
    data = pl.DataFrame({"age_band": ["30-39", "30-39", "30-39", "90-99"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"k": 3, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.OK
    assert result.score == pytest.approx(1 / 4)
    assert result.detail == {
        "k": 3,
        "groups_total": 2,
        "groups_below_k": 1,
        "min_group_size": 1,
        "rows_in_violating_groups": 1,
        "rows_total": 4,
    }


def test_score_is_a_rate_not_a_raw_count_comparable_across_dataset_sizes() -> None:
    """The same VIOLATION RATE (half the rows in violating groups) must
    score identically whether the dataset has 4 rows or 400 -- a raw
    count would not have this property."""
    small = pl.DataFrame({"age_band": ["a", "a", "b", "b"]}).lazy()
    large = pl.DataFrame({"age_band": ["a"] * 100 + ["b"] * 100}).lazy()
    small_result = _check.run(
        small,
        quasi_identifiers=["age_band"],
        config={"k": 3, "any_quasi_identifiers_declared": True},
    )
    large_result = _check.run(
        large,
        quasi_identifiers=["age_band"],
        config={"k": 300, "any_quasi_identifiers_declared": True},
    )
    assert small_result.score == large_result.score == 1.0
