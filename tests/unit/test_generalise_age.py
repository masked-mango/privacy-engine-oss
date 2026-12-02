import datetime as dt

import pytest

from privacy_engine.core.errors import ValueLevelError
from privacy_engine.transforms.generalise import generalise_age

REFERENCE_DATE = dt.date(2026, 8, 9)


def test_null_in_null_out() -> None:
    assert generalise_age(None, reference_date=REFERENCE_DATE, band_size=10) is None


@pytest.mark.parametrize(
    "dob,expected",
    [
        ("1991-03-14", "30-39"),
        ("1978-11-30", "40-49"),
        ("2001-06-01", "20-29"),
    ],
)
def test_matches_verified_reference_output(dob: str, expected: str) -> None:
    assert generalise_age(dob, reference_date=REFERENCE_DATE, band_size=10) == expected


def test_future_dob_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_age("2030-01-01", reference_date=REFERENCE_DATE, band_size=10)
    assert exc_info.value.reason_code == "future_dob"


def test_unparseable_dob_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_age("not-a-date", reference_date=REFERENCE_DATE, band_size=10)
    assert exc_info.value.reason_code == "unparseable_dob"


def test_invalid_calendar_date_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_age("2023-02-29", reference_date=REFERENCE_DATE, band_size=10)
    assert exc_info.value.reason_code == "unparseable_dob"


def test_implausible_age_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_age(
            "1800-01-01", reference_date=REFERENCE_DATE, band_size=10, max_plausible_age=120
        )
    assert exc_info.value.reason_code == "implausible_age"


def test_age_exactly_at_max_plausible_age_is_not_quarantined() -> None:
    dob = dt.date(REFERENCE_DATE.year - 120, REFERENCE_DATE.month, REFERENCE_DATE.day)
    result = generalise_age(
        dob.isoformat(), reference_date=REFERENCE_DATE, band_size=10, max_plausible_age=120
    )
    assert result is not None


def test_age_one_over_max_plausible_age_quarantines() -> None:
    dob = dt.date(REFERENCE_DATE.year - 121, REFERENCE_DATE.month, REFERENCE_DATE.day)
    with pytest.raises(ValueLevelError, match="implausible_age"):
        generalise_age(
            dob.isoformat(), reference_date=REFERENCE_DATE, band_size=10, max_plausible_age=120
        )


def test_band_boundary_just_before_birthday() -> None:
    # dob's birthday is one day after reference_date -> birthday not yet
    # passed this year -> age is one less than the naive year difference.
    dob = "1990-08-10"  # ref = 2026-08-09
    assert generalise_age(dob, reference_date=REFERENCE_DATE, band_size=10) == "30-39"  # age 35


def test_band_boundary_exactly_on_birthday() -> None:
    dob = "1990-08-09"  # birthday == reference_date -> birthday has passed
    assert generalise_age(dob, reference_date=REFERENCE_DATE, band_size=10) == "30-39"  # age 36


def test_leap_day_dob_is_calendar_correct() -> None:
    # Born on a leap day; reference date is not a leap year -- must not raise.
    result = generalise_age("2000-02-29", reference_date=dt.date(2026, 3, 1), band_size=10)
    assert result == "20-29"


def test_band_size_zero_or_negative_raises_value_error() -> None:
    with pytest.raises(ValueError, match="band_size"):
        generalise_age("1990-01-01", reference_date=REFERENCE_DATE, band_size=0)
    with pytest.raises(ValueError, match="band_size"):
        generalise_age("1990-01-01", reference_date=REFERENCE_DATE, band_size=-5)
