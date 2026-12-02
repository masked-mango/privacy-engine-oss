import pytest

from privacy_engine.classify.classifier import TaxonomyClassifier
from privacy_engine.classify.taxonomy import MatchType, Taxonomy, TaxonomyRule
from privacy_engine.core.errors import TaxonomyError
from privacy_engine.core.models import Category, Field, FieldDType


def _taxonomy(rules: list[TaxonomyRule], domain: str = "test") -> Taxonomy:
    return Taxonomy(version=1, domain=domain, rules=rules)


def _rule(
    id: str,
    category: Category,
    match_type: MatchType,
    pattern: str,
    union_group: str | None = None,
) -> TaxonomyRule:
    return TaxonomyRule(
        id=id,
        category=category,
        match_type=match_type,
        pattern=pattern,
        case_sensitive=False,
        description="test rule",
        union_group=union_group,
    )


def test_classify_returns_stable_position_order() -> None:
    taxonomy = _taxonomy([_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")])
    classifier = TaxonomyClassifier(taxonomy)

    # Deliberately out-of-position-order input list.
    fields = [
        Field(name="c", dtype=FieldDType.STRING, position=2),
        Field(name="a", dtype=FieldDType.STRING, position=0),
        Field(name="b", dtype=FieldDType.STRING, position=1),
    ]
    results = classifier.classify(fields)
    assert [r.field_name for r in results] == ["a", "b", "c"]


def test_unmatched_field_yields_unclassified() -> None:
    taxonomy = _taxonomy([_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")])
    classifier = TaxonomyClassifier(taxonomy)

    [result] = classifier.classify(
        [Field(name="totally_unrelated", dtype=FieldDType.STRING, position=0)]
    )
    assert result.categories == [Category.UNCLASSIFIED]
    assert result.matched_rules == []
    assert result.matched_patterns == []
    assert result.confidence == 0.0


def test_matched_field_reports_rule_id_and_configured_pattern() -> None:
    taxonomy = _taxonomy(
        [_rule("salary_rule", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r"^(salary|premium)$")]
    )
    classifier = TaxonomyClassifier(taxonomy)

    [result] = classifier.classify([Field(name="salary", dtype=FieldDType.FLOAT, position=0)])
    assert result.categories == [Category.SENSITIVE_ATTRIBUTE]
    assert result.matched_rules == ["salary_rule"]
    assert result.matched_patterns == [r"^(salary|premium)$"]  # configured pattern, not "salary"
    assert result.confidence == 1.0


def test_domain_pack_property_reflects_taxonomy_domain() -> None:
    taxonomy = _taxonomy([], domain="insurance")
    classifier = TaxonomyClassifier(taxonomy)
    assert classifier.domain_pack == "insurance"


def test_union_group_field_gets_multiple_categories_and_matched_rules() -> None:
    """End-to-end proof that a real classify() call, not just matcher.py in
    isolation, produces the plural categories/matched_rules/
    matched_patterns for a field matched by a union_group."""
    taxonomy = _taxonomy(
        [
            _rule(
                "condition_special",
                Category.SPECIAL_CATEGORY,
                MatchType.EXACT,
                "condition",
                union_group="patient_risk",
            ),
            _rule(
                "condition_qi",
                Category.QUASI_IDENTIFIER,
                MatchType.EXACT,
                "condition",
                union_group="patient_risk",
            ),
        ]
    )
    classifier = TaxonomyClassifier(taxonomy)

    [result] = classifier.classify([Field(name="condition", dtype=FieldDType.STRING, position=0)])
    assert set(result.categories) == {Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER}
    assert set(result.matched_rules) == {"condition_special", "condition_qi"}
    assert set(result.matched_patterns) == {"condition"}
    assert result.confidence == 1.0


def test_same_tier_conflict_on_a_real_field_raises_taxonomy_error() -> None:
    """A same-tier regex/regex conflict is not caught at load time (Taxonomy
    doesn't attempt regex-overlap analysis) -- it surfaces here, at
    classify time, grounded in the actual field being classified."""
    taxonomy = _taxonomy(
        [
            _rule("customer_rule", Category.DIRECT_IDENTIFIER, MatchType.REGEX, r"^customer_.*$"),
            _rule("email_rule", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r".*email.*"),
        ]
    )
    classifier = TaxonomyClassifier(taxonomy, taxonomy_path="domains/test/taxonomy.yaml")

    with pytest.raises(TaxonomyError) as exc_info:
        classifier.classify([Field(name="customer_email", dtype=FieldDType.STRING, position=0)])
    assert "customer_email" in str(exc_info.value)
    assert exc_info.value.taxonomy_path == "domains/test/taxonomy.yaml"
