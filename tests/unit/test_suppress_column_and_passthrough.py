import polars as pl

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.suppress import SuppressColumnTransform


def _classification(field_name: str) -> Classification:
    return Classification(
        field_name=field_name,
        categories=[Category.QUASI_IDENTIFIER],
        matched_rules=["r"],
        matched_patterns=["p"],
        domain_pack="test",
    )


def test_apply_drops_the_classified_column() -> None:
    frame = pl.DataFrame({"gender": ["m", "f"], "salary": [1, 2]}).lazy()
    result = (
        SuppressColumnTransform()
        .apply(frame, classifications=[_classification("gender")], config={})
        .collect()
    )
    assert "gender" not in result.columns
    assert "salary" in result.columns


def test_apply_drops_multiple_classified_columns() -> None:
    frame = pl.DataFrame({"a": [1], "b": [2], "c": [3]}).lazy()
    result = (
        SuppressColumnTransform()
        .apply(frame, classifications=[_classification("a"), _classification("b")], config={})
        .collect()
    )
    assert result.columns == ["c"]


def test_name_property() -> None:
    assert SuppressColumnTransform().name == "suppress_column"
