"""Tests for the Transform-protocol adapter classes (the vectorized
production path), one file covering all four since they share the same
shape: build a small frame, apply, assert on both the value column and the
quarantine sidecar column."""

import datetime as dt
from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.transforms.generalise import (
    GeneraliseAgeTransform,
    GeneraliseDateTransform,
    GeneraliseNumericBandTransform,
    GeneraliseStructuredCodeTransform,
)
from privacy_engine.transforms.identifiers import load_identifiers

REPO_ROOT = Path(__file__).resolve().parents[2]


def _classification(field_name: str) -> Classification:
    return Classification(
        field_name=field_name,
        categories=[Category.QUASI_IDENTIFIER],
        matched_rules=["some_rule"],
        matched_patterns=["some_pattern"],
        domain_pack="test",
        confidence=1.0,
    )


# --- generalise_age ---------------------------------------------------------


def test_generalise_age_apply_matches_scalar_oracle() -> None:
    frame = pl.DataFrame({"dob": ["1991-03-14", "1978-11-30", None, "2030-01-01"]}).lazy()
    transform = GeneraliseAgeTransform()
    result = transform.apply(
        frame,
        classifications=[_classification("dob")],
        config={"band_size": 10, "reference_date": dt.date(2026, 8, 9)},
    ).collect()

    assert result["dob"].to_list() == ["30-39", "40-49", None, None]
    reasons = result[quarantine_column_name("dob")].to_list()
    assert reasons == [None, None, None, "future_dob"]


def test_generalise_age_rejects_non_positive_band_size() -> None:
    frame = pl.DataFrame({"dob": ["1991-03-14"]}).lazy()
    transform = GeneraliseAgeTransform()
    with pytest.raises(ValueError, match="band_size"):
        transform.apply(
            frame,
            classifications=[_classification("dob")],
            config={"band_size": 0, "reference_date": dt.date(2026, 8, 9)},
        )


def test_generalise_age_rejects_non_int_band_size() -> None:
    frame = pl.DataFrame({"dob": ["1991-03-14"]}).lazy()
    with pytest.raises(TypeError, match="band_size"):
        GeneraliseAgeTransform().apply(
            frame,
            classifications=[_classification("dob")],
            config={"band_size": "10", "reference_date": dt.date(2026, 8, 9)},
        )


def test_generalise_age_rejects_non_int_max_plausible_age() -> None:
    frame = pl.DataFrame({"dob": ["1991-03-14"]}).lazy()
    with pytest.raises(TypeError, match="max_plausible_age"):
        GeneraliseAgeTransform().apply(
            frame,
            classifications=[_classification("dob")],
            config={
                "band_size": 10,
                "max_plausible_age": "120",
                "reference_date": dt.date(2026, 8, 9),
            },
        )


def test_generalise_age_rejects_non_date_reference_date() -> None:
    frame = pl.DataFrame({"dob": ["1991-03-14"]}).lazy()
    with pytest.raises(TypeError, match="reference_date"):
        GeneraliseAgeTransform().apply(
            frame,
            classifications=[_classification("dob")],
            config={"band_size": 10, "reference_date": "2026-08-09"},
        )


def test_generalise_age_name_property() -> None:
    assert GeneraliseAgeTransform().name == "generalise_age"


# --- generalise_numeric_band -------------------------------------------------


def test_generalise_numeric_band_apply_matches_scalar_oracle() -> None:
    frame = pl.DataFrame({"salary": [32000, 91500, -500, None]}).lazy()
    transform = GeneraliseNumericBandTransform()
    result = transform.apply(
        frame,
        classifications=[_classification("salary")],
        config={"breaks": [30000, 50000, 70000, 90000]},
    ).collect()

    assert result["salary"].to_list() == ["30000-49999", "90000+", None, None]
    reasons = result[quarantine_column_name("salary")].to_list()
    assert reasons == [None, None, "out_of_range", None]


def test_generalise_numeric_band_rejects_non_list_breaks() -> None:
    frame = pl.DataFrame({"salary": [32000]}).lazy()
    with pytest.raises(TypeError, match="breaks"):
        GeneraliseNumericBandTransform().apply(
            frame, classifications=[_classification("salary")], config={"breaks": "not-a-list"}
        )


def test_generalise_numeric_band_name_property() -> None:
    assert GeneraliseNumericBandTransform().name == "generalise_numeric_band"


# --- generalise_structured_code ---------------------------------------------


def test_generalise_structured_code_apply_matches_scalar_oracle() -> None:
    identifiers = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    frame = pl.DataFrame({"postcode": ["SW1A 1AA", "sw1a1aa", "NOTAPOST", None]}).lazy()
    transform = GeneraliseStructuredCodeTransform()
    result = transform.apply(
        frame,
        classifications=[_classification("postcode")],
        config={"format": "uk_postcode", "level": "district", "identifiers": identifiers},
    ).collect()

    assert result["postcode"].to_list() == ["SW1A", "SW1A", None, None]
    reasons = result[quarantine_column_name("postcode")].to_list()
    assert reasons == [None, None, "malformed_structured_code", None]


def test_generalise_structured_code_accepts_a_code_read_as_an_integer() -> None:
    """A CSV column of all-digit codes is inferred as an integer dtype."""
    frame = pl.DataFrame({"code": [110001, None, 12]}, schema={"code": pl.Int64}).lazy()
    result = (
        GeneraliseStructuredCodeTransform()
        .apply(
            frame,
            classifications=[_classification("code")],
            config={
                "format": "in_pin",
                "level": "sorting_district",
                "identifiers": load_identifiers(
                    REPO_ROOT / "domains" / "_base" / "identifiers.yaml"
                ),
            },
        )
        .collect()
    )
    assert result["code"].to_list() == ["110", None, None]
    assert result[quarantine_column_name("code")].to_list() == [
        None,
        None,
        "malformed_structured_code",
    ]


def test_generalise_structured_code_rejects_unknown_format() -> None:
    identifiers = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    frame = pl.DataFrame({"postcode": ["SW1A 1AA"]}).lazy()
    transform = GeneraliseStructuredCodeTransform()
    with pytest.raises(ValueError, match="not defined"):
        transform.apply(
            frame,
            classifications=[_classification("postcode")],
            config={"format": "does_not_exist", "level": "district", "identifiers": identifiers},
        )


def test_generalise_structured_code_rejects_unknown_level() -> None:
    identifiers = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    frame = pl.DataFrame({"postcode": ["SW1A 1AA"]}).lazy()
    with pytest.raises(ValueError, match="not defined for format"):
        GeneraliseStructuredCodeTransform().apply(
            frame,
            classifications=[_classification("postcode")],
            config={
                "format": "uk_postcode",
                "level": "does_not_exist",
                "identifiers": identifiers,
            },
        )


def test_generalise_structured_code_rejects_non_str_format_or_level() -> None:
    identifiers = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    frame = pl.DataFrame({"postcode": ["SW1A 1AA"]}).lazy()
    with pytest.raises(TypeError):
        GeneraliseStructuredCodeTransform().apply(
            frame,
            classifications=[_classification("postcode")],
            config={"format": 123, "level": "district", "identifiers": identifiers},
        )


def test_generalise_structured_code_rejects_non_identifiers_config() -> None:
    frame = pl.DataFrame({"postcode": ["SW1A 1AA"]}).lazy()
    with pytest.raises(TypeError, match="identifiers"):
        GeneraliseStructuredCodeTransform().apply(
            frame,
            classifications=[_classification("postcode")],
            config={"format": "uk_postcode", "level": "district", "identifiers": "not-a-config"},
        )


def test_generalise_structured_code_name_property() -> None:
    assert GeneraliseStructuredCodeTransform().name == "generalise_structured_code"


# --- generalise_date ---------------------------------------------------------


def test_generalise_date_apply_matches_scalar_oracle() -> None:
    frame = pl.DataFrame({"joined": ["2024-07-15", "2026-12-31", "not-a-date", None]}).lazy()
    transform = GeneraliseDateTransform()
    result = transform.apply(
        frame, classifications=[_classification("joined")], config={"granularity": "week"}
    ).collect()

    assert result["joined"].to_list() == ["2024-W29", "2026-W53", None, None]
    reasons = result[quarantine_column_name("joined")].to_list()
    assert reasons == [None, None, "unparseable_date", None]


def test_generalise_date_rejects_invalid_granularity() -> None:
    frame = pl.DataFrame({"joined": ["2024-07-15"]}).lazy()
    transform = GeneraliseDateTransform()
    with pytest.raises(ValueError, match="granularity"):
        transform.apply(
            frame, classifications=[_classification("joined")], config={"granularity": "fortnight"}
        )


def test_generalise_date_rejects_invalid_valid_range() -> None:
    frame = pl.DataFrame({"joined": ["2024-07-15"]}).lazy()
    with pytest.raises(TypeError, match="valid_range"):
        GeneraliseDateTransform().apply(
            frame,
            classifications=[_classification("joined")],
            config={"granularity": "day", "valid_range": "not-a-tuple"},
        )


def test_generalise_date_accepts_valid_range() -> None:
    frame = pl.DataFrame({"joined": ["2024-07-15"]}).lazy()
    result = (
        GeneraliseDateTransform()
        .apply(
            frame,
            classifications=[_classification("joined")],
            config={
                "granularity": "day",
                "valid_range": (dt.date(2000, 1, 1), dt.date(2030, 1, 1)),
            },
        )
        .collect()
    )
    assert result["joined"][0] == "2024-07-15"


def test_generalise_date_name_property() -> None:
    assert GeneraliseDateTransform().name == "generalise_date"
