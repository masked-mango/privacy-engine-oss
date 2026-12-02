from pathlib import Path

import pytest

from privacy_engine.core.errors import ValueLevelError
from privacy_engine.transforms.generalise import generalise_structured_code
from privacy_engine.transforms.identifiers import IdentifiersConfig, load_identifiers

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def identifiers() -> IdentifiersConfig:
    return load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")


def test_null_in_null_out(identifiers: IdentifiersConfig) -> None:
    uk = identifiers.structured_codes["uk_postcode"]
    assert generalise_structured_code(None, format=uk, level="district") is None


@pytest.mark.parametrize(
    "value,format_name,level,expected",
    [
        ("SW1A 1AA", "uk_postcode", "district", "SW1A"),
        ("sw1a1aa", "uk_postcode", "district", "SW1A"),  # normalised first
        ("90210-1234", "us_zip", "zip3", "902"),
        ("400072", "in_pin", "sorting_district", "400"),
    ],
)
def test_matches_verified_reference_output(
    identifiers: IdentifiersConfig, value: str, format_name: str, level: str, expected: str
) -> None:
    fmt = identifiers.structured_codes[format_name]
    assert generalise_structured_code(value, format=fmt, level=level) == expected


def test_malformed_value_quarantines_not_sliced(identifiers: IdentifiersConfig) -> None:
    uk = identifiers.structured_codes["uk_postcode"]
    with pytest.raises(ValueLevelError) as exc_info:
        generalise_structured_code("NOTAPOST", format=uk, level="district")
    assert exc_info.value.reason_code == "malformed_structured_code"


def test_area_level_is_coarser_than_district(identifiers: IdentifiersConfig) -> None:
    uk = identifiers.structured_codes["uk_postcode"]
    assert generalise_structured_code("SW1A 1AA", format=uk, level="area") == "SW"
    assert generalise_structured_code("SW1A 1AA", format=uk, level="district") == "SW1A"
    assert generalise_structured_code("SW1A 1AA", format=uk, level="sector") == "SW1A 1"


def test_unknown_level_raises_value_error(identifiers: IdentifiersConfig) -> None:
    uk = identifiers.structured_codes["uk_postcode"]
    with pytest.raises(ValueError, match="level"):
        generalise_structured_code("SW1A 1AA", format=uk, level="does_not_exist")


def test_us_zip_without_extension(identifiers: IdentifiersConfig) -> None:
    us = identifiers.structured_codes["us_zip"]
    assert generalise_structured_code("90210", format=us, level="zip5") == "90210"
    assert generalise_structured_code("90210", format=us, level="zip3") == "902"


def test_malformed_in_pin_quarantines(identifiers: IdentifiersConfig) -> None:
    in_pin = identifiers.structured_codes["in_pin"]
    with pytest.raises(ValueLevelError, match="malformed_structured_code"):
        generalise_structured_code("0abc12", format=in_pin, level="zone")
