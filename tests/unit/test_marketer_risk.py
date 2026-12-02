import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.marketer_risk import MarketerRiskCheck

_check = MarketerRiskCheck()


def _naive_mean_of_reciprocal_group_size(group_sizes: list[int]) -> float:
    """The literal PHASE_3_PLAN.md formula, mean(1/group_size) taken over
    every RECORD (not every group) -- used to verify marketer_risk.py's
    groups_total/rows_total shortcut is the same number, not just an
    assumed-equivalent simplification."""
    per_record_values = [1 / size for size in group_sizes for _ in range(size)]
    return sum(per_record_values) / len(per_record_values)


def test_name() -> None:
    assert _check.name == "marketer_risk"


def test_empty_output_is_ok_zero_low_with_reason_code() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"


@pytest.mark.parametrize(
    "group_sizes",
    [
        [1, 1, 1],
        [5],
        [1, 2, 3, 4],
        [10, 1, 1, 1, 1, 1],
    ],
)
def test_groups_total_over_rows_total_matches_the_literal_per_record_mean(
    group_sizes: list[int],
) -> None:
    values = [f"g{i}" for i, size in enumerate(group_sizes) for _ in range(size)]
    data = pl.DataFrame({"age_band": values}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.OK
    assert result.score == pytest.approx(_naive_mean_of_reciprocal_group_size(group_sizes))


def test_all_groups_size_one_scores_one() -> None:
    data = pl.DataFrame({"age_band": ["a", "b", "c"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.score == 1.0


def test_one_giant_group_scores_low() -> None:
    data = pl.DataFrame({"age_band": ["a"] * 100}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.score == pytest.approx(1 / 100)
