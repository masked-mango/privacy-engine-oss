import datetime as dt

import polars as pl
from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.generalise import GeneraliseAgeTransform, generalise_age

REFERENCE_DATE = dt.date(2026, 8, 9)
BAND_SIZE = 10

_safe_dobs = st.dates(min_value=dt.date(REFERENCE_DATE.year - 100, 1, 1), max_value=REFERENCE_DATE)


def test_null_preserving() -> None:
    assert generalise_age(None, reference_date=REFERENCE_DATE, band_size=BAND_SIZE) is None


@given(dob_a=_safe_dobs, dob_b=_safe_dobs)
def test_monotonic_earlier_dob_never_yields_a_lower_band(dob_a: dt.date, dob_b: dt.date) -> None:
    """Earlier (or equal) dob -> greater or equal age -> the band's lower
    edge is never smaller. Both dates are drawn from a "safe" range that
    never triggers quarantine, so the comparison is always meaningful."""
    band_a = generalise_age(dob_a.isoformat(), reference_date=REFERENCE_DATE, band_size=BAND_SIZE)
    band_b = generalise_age(dob_b.isoformat(), reference_date=REFERENCE_DATE, band_size=BAND_SIZE)
    assert band_a is not None
    assert band_b is not None
    lo_a = int(band_a.split("-")[0])
    lo_b = int(band_b.split("-")[0])
    if dob_a <= dob_b:
        assert lo_a >= lo_b


@given(dob=_safe_dobs)
def test_scalar_matches_vectorized(dob: dt.date) -> None:
    scalar_result = generalise_age(
        dob.isoformat(), reference_date=REFERENCE_DATE, band_size=BAND_SIZE
    )

    frame = pl.DataFrame({"dob": [dob.isoformat()]}).lazy()
    classification = Classification(
        field_name="dob",
        categories=[Category.QUASI_IDENTIFIER],
        matched_rules=["r"],
        matched_patterns=["p"],
        domain_pack="test",
    )
    result = (
        GeneraliseAgeTransform()
        .apply(
            frame,
            classifications=[classification],
            config={"band_size": BAND_SIZE, "reference_date": REFERENCE_DATE},
        )
        .collect()
    )
    vectorized_result = result["dob"][0]

    assert scalar_result == vectorized_result
