import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.journalist_risk import ESTIMATOR_NAME, JournalistRiskCheck

_check = JournalistRiskCheck()


def _naive_mean_of_reciprocal_estimated_population_frequency(
    group_sizes: list[int], *, population_size: int
) -> float:
    """The literal per-record mean(1/Fk_hat) formula, computed the slow
    way over every record, to verify journalist_risk.py's groups_total/
    population_size shortcut is the same number."""
    rows_total = sum(group_sizes)
    sampling_fraction = rows_total / population_size
    per_record_values = [
        1 / (size / sampling_fraction) for size in group_sizes for _ in range(size)
    ]
    return sum(per_record_values) / len(per_record_values)


def test_name() -> None:
    assert _check.name == "journalist_risk"


def test_population_size_not_configured_is_not_configured() -> None:
    data = pl.DataFrame({"age_band": ["a"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.NOT_CONFIGURED
    assert result.score is None
    assert result.estimator is None


def test_population_size_zero_could_not_run() -> None:
    data = pl.DataFrame({"age_band": ["a"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": 0, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.COULD_NOT_RUN
    assert result.reason_code == "population_size_not_positive"


def test_population_size_negative_could_not_run() -> None:
    data = pl.DataFrame({"age_band": ["a"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": -10, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.COULD_NOT_RUN
    assert result.reason_code == "population_size_not_positive"


def test_population_size_smaller_than_released_rows_could_not_run() -> None:
    data = pl.DataFrame({"age_band": ["a", "b", "c"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": 2, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.COULD_NOT_RUN
    assert result.reason_code == "population_size_smaller_than_released_rows"


def test_no_default_population_size_is_ever_substituted() -> None:
    """Absence must resolve to NOT_CONFIGURED, never a fabricated number
    -- docs/adr/0018's central decision for this check."""
    data = pl.DataFrame({"age_band": ["a"] * 50}).lazy()
    result = _check.run(
        data, quasi_identifiers=["age_band"], config={"any_quasi_identifiers_declared": True}
    )
    assert result.status == CheckStatus.NOT_CONFIGURED


def test_empty_output_is_ok_zero_low_no_estimator() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": 1000, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"
    assert result.estimator is None


@pytest.mark.parametrize(
    ("group_sizes", "population_size"),
    [
        ([1, 1, 1], 3000),
        ([5], 100),
        ([1, 2, 3, 4], 4200000),
        ([10, 1, 1, 1, 1, 1], 50),
    ],
)
def test_score_matches_the_literal_per_record_mean(
    group_sizes: list[int], population_size: int
) -> None:
    values = [f"g{i}" for i, size in enumerate(group_sizes) for _ in range(size)]
    data = pl.DataFrame({"age_band": values}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": population_size, "any_quasi_identifiers_declared": True},
    )
    assert result.status == CheckStatus.OK
    expected = _naive_mean_of_reciprocal_estimated_population_frequency(
        group_sizes, population_size=population_size
    )
    assert result.score == pytest.approx(expected)


def test_estimator_note_present_with_non_empty_assumptions() -> None:
    data = pl.DataFrame({"age_band": ["a", "b"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": 4_200_000, "any_quasi_identifiers_declared": True},
    )
    assert result.estimator is not None
    assert result.estimator.estimator == ESTIMATOR_NAME
    assert len(result.estimator.assumptions) >= 1
    assert result.estimator.parameters["population_size"] == 4_200_000


def test_estimator_assumption_text_states_the_population_size() -> None:
    """The assumption text must be readable next to the number, not just
    machine-parseable from parameters -- printed as-is in both the JSON
    report and the CLI summary (docs/adr/0018)."""
    data = pl.DataFrame({"age_band": ["a", "b"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config={"population_size": 4_200_000, "any_quasi_identifiers_declared": True},
    )
    assert result.estimator is not None
    assert any("4,200,000" in a for a in result.estimator.assumptions)
