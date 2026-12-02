import pytest

from privacy_engine.core.errors import ValueLevelError
from privacy_engine.transforms.generalise import generalise_date


def test_null_in_null_out() -> None:
    assert generalise_date(None, granularity="day") is None


@pytest.mark.parametrize(
    "value,granularity,expected",
    [
        ("2024-07-15", "day", "2024-07-15"),
        ("2024-07-15", "week", "2024-W29"),
        ("2024-07-15", "month", "2024-07"),
        ("2024-07-15", "quarter", "2024-Q3"),
        ("2024-07-15", "year", "2024"),
        ("2026-01-04", "day", "2026-01-04"),
        ("2026-01-04", "week", "2026-W01"),
        ("2026-01-04", "month", "2026-01"),
        ("2026-01-04", "quarter", "2026-Q1"),
        ("2026-01-04", "year", "2026"),
        ("2026-12-31", "week", "2026-W53"),  # the ISO week trap
        ("2027-01-01", "week", "2026-W53"),  # same ISO week as above
        ("2025-03-31", "day", "2025-03-31"),
        ("2025-03-31", "week", "2025-W14"),
        ("2025-03-31", "month", "2025-03"),
        ("2025-03-31", "quarter", "2025-Q1"),
        ("2025-03-31", "year", "2025"),
    ],
)
def test_matches_verified_reference_output(value: str, granularity: str, expected: str) -> None:
    assert generalise_date(value, granularity=granularity) == expected  # type: ignore[arg-type]


def test_quarter_boundary() -> None:
    assert generalise_date("2026-03-31", granularity="quarter") == "2026-Q1"
    assert generalise_date("2026-04-01", granularity="quarter") == "2026-Q2"


def test_leap_day_generalises_normally() -> None:
    assert generalise_date("2024-02-29", granularity="day") == "2024-02-29"
    assert generalise_date("2024-02-29", granularity="month") == "2024-02"
    assert generalise_date("2024-02-29", granularity="quarter") == "2024-Q1"
    assert generalise_date("2024-02-29", granularity="year") == "2024"


def test_pre_epoch_date_is_not_quarantined() -> None:
    assert generalise_date("1969-07-20", granularity="day") == "1969-07-20"
    assert generalise_date("1969-07-20", granularity="year") == "1969"


def test_invalid_calendar_date_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_date("2023-02-29", granularity="day")
    assert exc_info.value.reason_code == "unparseable_date"


def test_unparseable_string_quarantines() -> None:
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_date("not-a-date", granularity="day")
    assert exc_info.value.reason_code == "unparseable_date"


def test_no_reference_date_parameter_exists() -> None:
    """Calendar-only semantics -- generalise_date must not accept or need a
    clock/reference_date, unlike generalise_age (CLAUDE.md section 4)."""
    import inspect

    params = inspect.signature(generalise_date).parameters
    assert "reference_date" not in params


def test_valid_range_unset_by_default_accepts_any_valid_date() -> None:
    assert generalise_date("1900-01-01", granularity="year") == "1900"


def test_valid_range_rejects_dates_outside_it() -> None:
    import datetime as dt

    with pytest.raises(ValueLevelError, match="date_out_of_configured_range"):
        generalise_date(
            "1900-01-01",
            granularity="year",
            valid_range=(dt.date(2000, 1, 1), dt.date(2030, 1, 1)),
        )
