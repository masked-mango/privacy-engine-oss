import polars as pl
import pytest

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.pseudonymise import PseudonymiseTransform, pseudonymise_value

TEST_KEY = b"test-key-not-a-secret"


def _classification(field_name: str) -> Classification:
    return Classification(
        field_name=field_name,
        categories=[Category.DIRECT_IDENTIFIER],
        matched_rules=["some_rule"],
        matched_patterns=["some_pattern"],
        domain_pack="test",
        confidence=1.0,
    )


def test_apply_pseudonymises_the_classified_column() -> None:
    frame = pl.DataFrame({"email": ["isha@example.com", None, "ISHA@example.com"]}).lazy()
    transform = PseudonymiseTransform()

    result = transform.apply(
        frame,
        classifications=[_classification("email")],
        config={"key": TEST_KEY},
    ).collect()

    expected = [
        pseudonymise_value(v, key=TEST_KEY) for v in ["isha@example.com", None, "ISHA@example.com"]
    ]
    assert result["email"].to_list() == expected
    # canonicalisation still holds through the vectorized path
    assert result["email"][0] == result["email"][2]


def test_apply_respects_configured_token_length() -> None:
    frame = pl.DataFrame({"id": ["abc"]}).lazy()
    transform = PseudonymiseTransform()

    result = transform.apply(
        frame, classifications=[_classification("id")], config={"key": TEST_KEY, "token_length": 32}
    ).collect()

    assert len(result["id"][0]) == 32


def test_apply_only_touches_classified_columns() -> None:
    frame = pl.DataFrame({"id": ["abc"], "untouched": ["still here"]}).lazy()
    transform = PseudonymiseTransform()

    result = transform.apply(
        frame, classifications=[_classification("id")], config={"key": TEST_KEY}
    ).collect()

    assert result["untouched"][0] == "still here"


def test_name_property() -> None:
    assert PseudonymiseTransform().name == "pseudonymise"


def test_apply_rejects_non_bytes_key() -> None:
    frame = pl.DataFrame({"id": ["abc"]}).lazy()
    transform = PseudonymiseTransform()
    with pytest.raises(TypeError, match="key"):
        transform.apply(frame, classifications=[_classification("id")], config={"key": "not-bytes"})


def test_apply_rejects_non_int_token_length() -> None:
    frame = pl.DataFrame({"id": ["abc"]}).lazy()
    transform = PseudonymiseTransform()
    with pytest.raises(TypeError, match="token_length"):
        transform.apply(
            frame,
            classifications=[_classification("id")],
            config={"key": TEST_KEY, "token_length": "16"},
        )
