import datetime as dt

import polars as pl
from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.generalise import GeneraliseDateTransform, generalise_date

_valid_dates = st.dates(min_value=dt.date(1900, 1, 1), max_value=dt.date(2100, 1, 1))
_granularities = st.sampled_from(["day", "week", "month", "quarter", "year"])


def test_null_preserving() -> None:
    for granularity in ("day", "week", "month", "quarter", "year"):
        assert generalise_date(None, granularity=granularity) is None  # type: ignore[arg-type]


@given(date=_valid_dates)
def test_deterministic_across_repeated_calls(date: dt.date) -> None:
    first = generalise_date(date.isoformat(), granularity="day")
    second = generalise_date(date.isoformat(), granularity="day")
    assert first == second


@given(date=_valid_dates)
def test_day_granularity_is_idempotent(date: dt.date) -> None:
    """Applying day-granularity generalisation to its own output changes
    nothing further -- output format equals input format for this
    granularity specifically."""
    once = generalise_date(date.isoformat(), granularity="day")
    assert once is not None
    twice = generalise_date(once, granularity="day")
    assert once == twice


@given(date=_valid_dates, granularity=_granularities)
def test_scalar_matches_vectorized(date: dt.date, granularity: str) -> None:
    scalar_result = generalise_date(date.isoformat(), granularity=granularity)  # type: ignore[arg-type]

    frame = pl.DataFrame({"event_date": [date.isoformat()]}).lazy()
    classification = Classification(
        field_name="event_date",
        categories=[Category.QUASI_IDENTIFIER],
        matched_rules=["r"],
        matched_patterns=["p"],
        domain_pack="test",
    )
    result = (
        GeneraliseDateTransform()
        .apply(frame, classifications=[classification], config={"granularity": granularity})
        .collect()
    )
    vectorized_result = result["event_date"][0]

    assert scalar_result == vectorized_result
