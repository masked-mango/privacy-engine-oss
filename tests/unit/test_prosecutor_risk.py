import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.prosecutor_risk import ProsecutorRiskCheck

_check = ProsecutorRiskCheck()


def test_name() -> None:
    assert _check.name == "prosecutor_risk"


def test_empty_output_is_ok_zero_low_with_reason_code() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"
    # The degenerate short-circuit is also the divide-by-zero guard: no
    # exception is raised computing 1/min(group_size) over zero groups.


def test_smallest_group_dominates_the_score() -> None:
    # One lone record (group size 1) among two well-populated groups.
    data = pl.DataFrame({"age_band": ["a", "a", "a", "b", "b", "b", "c"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 1.0  # 1 / min_group_size(1)
    assert result.detail["min_group_size"] == 1


def test_uniformly_large_groups_score_low() -> None:
    data = pl.DataFrame({"age_band": ["a"] * 10 + ["b"] * 10}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.score == pytest.approx(1 / 10)
