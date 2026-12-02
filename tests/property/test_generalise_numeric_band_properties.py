import polars as pl
from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.generalise import (
    GeneraliseNumericBandTransform,
    generalise_numeric_band,
)

BREAKS = [30000, 50000, 70000, 90000]
_in_range_values = st.floats(
    min_value=BREAKS[0], max_value=200000, allow_nan=False, allow_infinity=False
)


def test_null_preserving() -> None:
    assert generalise_numeric_band(None, breaks=BREAKS) is None


@given(a=_in_range_values, b=_in_range_values)
def test_monotonic(a: float, b: float) -> None:
    """a <= b => band(a) <= band(b), using the label's lower edge as the
    ordering key (both the finite bands and the open-ended top band, whose
    lower edge is breaks[-1])."""

    def lower_edge(label: str) -> int:
        return int(label.rstrip("+").split("-")[0])

    band_a = generalise_numeric_band(a, breaks=BREAKS)
    band_b = generalise_numeric_band(b, breaks=BREAKS)
    assert band_a is not None
    assert band_b is not None
    if a <= b:
        assert lower_edge(band_a) <= lower_edge(band_b)


@given(value=_in_range_values)
def test_scalar_matches_vectorized(value: float) -> None:
    scalar_result = generalise_numeric_band(value, breaks=BREAKS)

    frame = pl.DataFrame({"amount": [value]}).lazy()
    classification = Classification(
        field_name="amount",
        categories=[Category.SENSITIVE_ATTRIBUTE],
        matched_rules=["r"],
        matched_patterns=["p"],
        domain_pack="test",
    )
    result = (
        GeneraliseNumericBandTransform()
        .apply(frame, classifications=[classification], config={"breaks": BREAKS})
        .collect()
    )
    vectorized_result = result["amount"][0]

    assert scalar_result == vectorized_result
