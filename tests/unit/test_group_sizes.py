import polars as pl

from privacy_engine.validate.group_sizes import GROUP_SIZE_COLUMN, compute_group_sizes
from privacy_engine.validate.models import DegenerateState


def test_no_columns_released_takes_precedence_over_everything() -> None:
    """Zero columns implies zero rows too -- state 1 must win regardless
    of the other flags (PHASE_3_PLAN.md section 3.3's fixed precedence)."""
    data = pl.DataFrame({}).lazy()
    result = compute_group_sizes(data, quasi_identifiers=[], any_quasi_identifiers_declared=True)
    assert result is DegenerateState.NO_COLUMNS_RELEASED


def test_empty_output_when_columns_present_but_no_rows() -> None:
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert result is DegenerateState.EMPTY_OUTPUT


def test_no_quasi_identifiers_declared_when_taxonomy_never_declared_one() -> None:
    data = pl.DataFrame({"salary_band": ["30000-59999"]}).lazy()
    result = compute_group_sizes(data, quasi_identifiers=[], any_quasi_identifiers_declared=False)
    assert result is DegenerateState.NO_QUASI_IDENTIFIERS_DECLARED


def test_no_quasi_identifiers_in_output_distinct_from_none_declared() -> None:
    """Rows present, a QI rule WAS declared, but none of the matching
    fields survived into this output -- a different fact from
    NO_QUASI_IDENTIFIERS_DECLARED, and must report a different state even
    though both score identically."""
    data = pl.DataFrame({"salary_band": ["30000-59999"]}).lazy()
    result = compute_group_sizes(data, quasi_identifiers=[], any_quasi_identifiers_declared=True)
    assert result is DegenerateState.NO_QUASI_IDENTIFIERS_IN_OUTPUT


def test_precedence_zero_rows_beats_no_quasi_identifiers_declared() -> None:
    """A run that is simultaneously zero-row and has no declared QI must
    report EMPTY_OUTPUT (order 2), not NO_QUASI_IDENTIFIERS_DECLARED
    (order 3) -- deterministic precedence, not incidental."""
    data = pl.DataFrame({"age_band": pl.Series([], dtype=pl.Utf8)}).lazy()
    result = compute_group_sizes(data, quasi_identifiers=[], any_quasi_identifiers_declared=False)
    assert result is DegenerateState.EMPTY_OUTPUT


def test_real_group_sizes_single_quasi_identifier() -> None:
    data = pl.DataFrame({"age_band": ["30-39", "30-39", "40-49"]}).lazy()
    result = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert isinstance(result, pl.DataFrame)
    rows = {row["age_band"]: row[GROUP_SIZE_COLUMN] for row in result.to_dicts()}
    assert rows == {"30-39": 2, "40-49": 1}


def test_real_group_sizes_multiple_quasi_identifiers() -> None:
    data = pl.DataFrame(
        {
            "age_band": ["30-39", "30-39", "30-39"],
            "district": ["SW1A", "SW1A", "EC1A"],
        }
    ).lazy()
    result = compute_group_sizes(
        data,
        quasi_identifiers=["age_band", "district"],
        any_quasi_identifiers_declared=True,
    )
    assert isinstance(result, pl.DataFrame)
    assert result.height == 2
    sizes = dict(
        zip(result["district"].to_list(), result[GROUP_SIZE_COLUMN].to_list(), strict=False)
    )
    assert sizes == {"SW1A": 2, "EC1A": 1}


def test_group_sizes_output_is_sorted_deterministically() -> None:
    data = pl.DataFrame({"age_band": ["z", "a", "m", "a"]}).lazy()
    result = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert isinstance(result, pl.DataFrame)
    assert result["age_band"].to_list() == ["a", "m", "z"]


def test_group_sizes_deterministic_across_repeated_calls() -> None:
    data = pl.DataFrame({"age_band": ["30-39", "40-49", "30-39", "50-59"]}).lazy()
    first = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    second = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert isinstance(first, pl.DataFrame)
    assert isinstance(second, pl.DataFrame)
    assert first.equals(second)


def test_null_quasi_identifier_value_is_its_own_group() -> None:
    data = pl.DataFrame({"age_band": ["30-39", None, None]}).lazy()
    result = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert isinstance(result, pl.DataFrame)
    null_row = result.filter(pl.col("age_band").is_null())
    assert null_row[GROUP_SIZE_COLUMN].to_list() == [2]


def test_single_row_is_its_own_group_of_size_one() -> None:
    data = pl.DataFrame({"age_band": ["30-39"]}).lazy()
    result = compute_group_sizes(
        data, quasi_identifiers=["age_band"], any_quasi_identifiers_declared=True
    )
    assert isinstance(result, pl.DataFrame)
    assert result[GROUP_SIZE_COLUMN].to_list() == [1]
