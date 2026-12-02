import pytest

from privacy_engine.core.errors import ValueLevelError
from privacy_engine.transforms.generalise import generalise_numeric_band

BREAKS = [30000, 50000, 70000, 90000]


def test_null_in_null_out() -> None:
    assert generalise_numeric_band(None, breaks=BREAKS) is None


@pytest.mark.parametrize(
    "value,expected",
    [
        (32000, "30000-49999"),
        (58000, "50000-69999"),
        (91500, "90000+"),
    ],
)
def test_matches_verified_reference_output(value: float, expected: str) -> None:
    assert generalise_numeric_band(value, breaks=BREAKS) == expected


def test_below_range_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_numeric_band(-500, breaks=BREAKS)
    assert exc_info.value.reason_code == "out_of_range"


def test_lower_boundary_lands_in_upper_band() -> None:
    # Half-open [lo, hi) -- a value exactly on a break lands in the upper band.
    assert generalise_numeric_band(30000, breaks=BREAKS) == "30000-49999"
    assert generalise_numeric_band(50000, breaks=BREAKS) == "50000-69999"


def test_value_just_below_a_break_stays_in_lower_band() -> None:
    assert generalise_numeric_band(49999, breaks=BREAKS) == "30000-49999"


def test_top_break_boundary_is_real_output_not_quarantine() -> None:
    # 90000 is the top break -- >= breaks[-1] is the real, open-ended band.
    assert generalise_numeric_band(90000, breaks=BREAKS) == "90000+"


def test_value_just_below_bottom_break_quarantines() -> None:
    with pytest.raises(ValueLevelError, match="out_of_range"):
        generalise_numeric_band(29999, breaks=BREAKS)


def test_value_exactly_at_bottom_break_does_not_quarantine() -> None:
    assert generalise_numeric_band(30000, breaks=BREAKS) is not None


@pytest.mark.parametrize(
    "breaks",
    [
        [30000],  # too short
        [50000, 30000, 90000],  # not increasing
        [30000, 30000, 90000],  # duplicate
    ],
)
def test_malformed_breaks_rejected(breaks: list[int]) -> None:
    with pytest.raises(ValueError, match="breaks"):
        generalise_numeric_band(50000, breaks=breaks)
