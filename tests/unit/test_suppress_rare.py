import json

import polars as pl
import pytest

from privacy_engine.transforms.suppress import suppress_rare


def test_matches_verified_reference_output() -> None:
    """Reproduces TRANSFORM_COVERAGE.md's worked table: 4 groups of sizes
    [4, 3, 1, 1] over 9 rows; k=3; groups >= 3 survive."""
    frame = pl.DataFrame(
        {
            "age_band": ["30-39"] * 4 + ["40-49"] * 3 + ["60-69", "20-29"],
            "district": ["SW1A"] * 4 + ["EC1A"] * 3 + ["SW1A", "M1"],
        }
    ).lazy()

    result, report = suppress_rare(frame, quasi_ids=["age_band", "district"], k=3, strategy="drop")

    assert report.k == 3
    assert report.groups_total == 4
    assert report.groups_suppressed == 2
    assert report.rows_in == 9
    assert report.rows_out == 7
    assert report.rows_suppressed == 2
    assert result.collect().height == 7
    # two violating groups, both of size 1 (60-69/SW1A and 20-29/M1)
    assert report.violation_size_histogram == {1: 2}
    assert report.smallest_violating_group_size == 1


def test_k_boundary_group_size_equal_to_k_survives() -> None:
    frame = pl.DataFrame({"q": ["a", "a", "a"]}).lazy()
    result, report = suppress_rare(frame, quasi_ids=["q"], k=3, strategy="drop")
    assert result.collect().height == 3
    assert report.rows_suppressed == 0


def test_k_boundary_group_size_one_less_than_k_is_suppressed() -> None:
    frame = pl.DataFrame({"q": ["a", "a"]}).lazy()
    result, report = suppress_rare(frame, quasi_ids=["q"], k=3, strategy="drop")
    assert result.collect().height == 0
    assert report.rows_suppressed == 2


def test_empty_frame_is_legitimate_not_a_crash() -> None:
    frame = pl.DataFrame({"q": []}, schema={"q": pl.Utf8}).lazy()
    result, report = suppress_rare(frame, quasi_ids=["q"], k=5, strategy="drop")
    assert result.collect().height == 0
    assert report.rows_in == 0
    assert report.rows_out == 0
    assert report.groups_total == 0
    assert report.violation_size_histogram == {}
    assert report.smallest_violating_group_size is None


def test_nulls_already_present_group_with_other_nulls() -> None:
    frame = pl.DataFrame({"q": [None, None, "a"]}, schema={"q": pl.Utf8}).lazy()
    result, report = suppress_rare(frame, quasi_ids=["q"], k=3, strategy="drop")
    # the null group has size 2 < 3 -> suppressed; the "a" group has size 1 < 3 -> suppressed
    assert result.collect().height == 0
    assert report.groups_suppressed == 2


def test_single_quasi_id_hr_shape() -> None:
    frame = pl.DataFrame({"age_band": ["30-39"] * 5 + ["40-49"]}).lazy()
    result, report = suppress_rare(frame, quasi_ids=["age_band"], k=5, strategy="drop")
    assert result.collect().height == 5
    assert report.rows_suppressed == 1


def test_k_zero_or_negative_raises() -> None:
    frame = pl.DataFrame({"q": ["a"]}).lazy()
    with pytest.raises(ValueError, match="k must be positive"):
        suppress_rare(frame, quasi_ids=["q"], k=0)
    with pytest.raises(ValueError, match="k must be positive"):
        suppress_rare(frame, quasi_ids=["q"], k=-1)


def test_empty_quasi_ids_raises() -> None:
    frame = pl.DataFrame({"q": ["a"]}).lazy()
    with pytest.raises(ValueError, match="quasi_ids must not be empty"):
        suppress_rare(frame, quasi_ids=[], k=5)


def test_unimplemented_strategy_raises() -> None:
    frame = pl.DataFrame({"q": ["a"]}).lazy()
    with pytest.raises(NotImplementedError, match="reserved"):
        suppress_rare(frame, quasi_ids=["q"], k=5, strategy="generalise")  # type: ignore[arg-type]


# --- mask strategy -----------------------------------------------------------


def test_mask_strategy_keeps_all_rows() -> None:
    frame = pl.DataFrame(
        {
            "age_band": ["30-39"] * 4 + ["40-49"] * 3 + ["60-69", "20-29"],
            "district": ["SW1A"] * 4 + ["EC1A"] * 3 + ["SW1A", "M1"],
            "salary_band": ["50000-69999"] * 9,
        }
    ).lazy()

    result, report = suppress_rare(frame, quasi_ids=["age_band", "district"], k=3, strategy="mask")
    collected = result.collect()

    assert collected.height == 9  # no rows dropped
    assert report.rows_in == 9
    assert report.rows_out == 9
    assert report.rows_suppressed == 2  # rows whose quasi-ids were masked
    # non-quasi columns survive untouched even for masked rows
    assert collected["salary_band"].null_count() == 0


def test_mask_strategy_nulls_only_quasi_id_columns() -> None:
    frame = pl.DataFrame({"q": ["a", "a", "b"], "other": ["x", "y", "z"]}).lazy()
    result, _ = suppress_rare(frame, quasi_ids=["q"], k=3, strategy="mask")
    collected = result.collect()
    assert collected["q"].to_list() == [None, None, None]
    assert collected["other"].to_list() == ["x", "y", "z"]


# --- violation_size_histogram (docs/adr/0017) --------------------------------


def test_histogram_groups_violations_by_size_not_by_value() -> None:
    """Twelve size-1 groups, five size-2 groups -- {1: 12, 2: 5}, the
    plan's own worked example (PHASE_3_PLAN.md section 2.2)."""
    ones = [f"one-{i}" for i in range(12)]
    twos = [f"two-{i}" for i in range(5) for _ in range(2)]
    frame = pl.DataFrame({"q": ones + twos}).lazy()
    _, report = suppress_rare(frame, quasi_ids=["q"], k=3, strategy="drop")
    assert report.violation_size_histogram == {1: 12, 2: 5}
    assert report.smallest_violating_group_size == 1
    assert report.groups_suppressed == 17


def test_report_never_carries_a_raw_quasi_identifier_value() -> None:
    """The value 'super-secret-value' must never appear anywhere in the
    report, serialised or not -- only counts and column names do
    (docs/adr/0017's whole point: the old QuasiGroupViolation shape put
    exactly this kind of value back into the audit trail)."""
    frame = pl.DataFrame({"q": ["super-secret-value"]}).lazy()
    _, report = suppress_rare(frame, quasi_ids=["q"], k=5, strategy="drop")
    dumped = report.model_dump_json()
    assert "super-secret-value" not in dumped


def test_histogram_json_keys_are_sorted_ascending_for_byte_stability() -> None:
    """dict[int, int] serialises with string keys -- assert the ORDER is
    ascending by group size, not assumed from Pydantic's dict handling
    (PHASE_3_PLAN.md section 2.2's explicit instruction)."""
    ones = ["a"]
    twos = ["b", "b"]
    threes = ["c", "c", "c"]
    frame = pl.DataFrame({"q": threes + twos + ones}).lazy()  # deliberately out of order
    _, report = suppress_rare(frame, quasi_ids=["q"], k=10, strategy="drop")
    dumped = json.loads(report.model_dump_json())
    assert list(dumped["violation_size_histogram"].keys()) == ["1", "2", "3"]
