import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.uniqueness import UniquenessCheck

_check = UniquenessCheck()


def test_name() -> None:
    assert _check.name == "uniqueness"


def test_empty_output_is_ok_zero_low_with_reason_code() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"


def test_no_quasi_identifiers_declared_reason_code() -> None:
    data = pl.DataFrame({"salary_band": ["30000-59999"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=[], config={"any_quasi_identifiers_declared": False}
    )
    assert result.reason_code == "no_quasi_identifiers_declared"


def test_all_unique_scores_one() -> None:
    data = pl.DataFrame({"age_band": ["a", "b", "c"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 1.0
    assert result.detail == {"groups_total": 3, "unique_groups": 3, "rows_total": 3}


def test_no_unique_groups_scores_zero() -> None:
    data = pl.DataFrame({"age_band": ["a", "a", "b", "b"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.score == 0.0


def test_mixed_group_sizes() -> None:
    # groups: a(size 2), b(size 1), c(size 1) -- 4 rows, 2 unique rows.
    data = pl.DataFrame({"age_band": ["a", "a", "b", "c"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.score == pytest.approx(2 / 4)


def test_never_could_not_run_no_configurable_threshold() -> None:
    """Uniqueness has no undeclared-threshold failure mode -- unlike
    k-anonymity, an empty config dict beyond the required flag never
    produces COULD_NOT_RUN."""
    data = pl.DataFrame({"age_band": ["a"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
