import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from privacy_engine.core.models import (
    Category,
    CheckResult,
    CheckStatus,
    Classification,
    EstimatorNote,
    Field,
    FieldDType,
    Record,
    treated_as_sensitive,
)


@pytest.mark.parametrize(
    ("category", "expected"),
    [
        (Category.DIRECT_IDENTIFIER, True),
        (Category.QUASI_IDENTIFIER, True),
        (Category.SENSITIVE_ATTRIBUTE, True),
        (Category.FREE_TEXT, True),
        (Category.UNCLASSIFIED, True),
        (Category.PROHIBITED, True),
        (Category.SPECIAL_CATEGORY, True),
        (Category.NON_SENSITIVE, False),
    ],
)
def test_treated_as_sensitive_covers_all_categories(category: Category, expected: bool) -> None:
    assert treated_as_sensitive(category) is expected


def test_field_is_frozen() -> None:
    field = Field(name="salary", dtype=FieldDType.FLOAT, position=0)
    with pytest.raises(ValidationError):
        field.name = "renamed"  # type: ignore[misc]


def test_classification_is_frozen() -> None:
    classification = Classification(
        field_name="salary",
        categories=[Category.SENSITIVE_ATTRIBUTE],
        matched_rules=["salary_regex"],
        matched_patterns=["^salary$"],
        domain_pack="insurance",
        confidence=1.0,
    )
    with pytest.raises(ValidationError):
        classification.categories = [Category.NON_SENSITIVE]  # type: ignore[misc]


def test_classification_categories_must_not_be_empty() -> None:
    with pytest.raises(ValidationError):
        Classification(
            field_name="x",
            categories=[],
            matched_rules=[],
            matched_patterns=[],
            domain_pack="test",
        )


def test_classification_categories_is_index_aligned_with_matched_rules() -> None:
    """categories[i] is the category matched_rules[i] assigned -- NOT
    independently sorted or deduplicated, since policy/resolver.py needs
    this positional correspondence to resolve each matched rule against
    its own category."""
    classification = Classification(
        field_name="x",
        categories=[Category.SENSITIVE_ATTRIBUTE, Category.QUASI_IDENTIFIER],
        matched_rules=["rule_a", "rule_b"],
        matched_patterns=["pa", "pb"],
        domain_pack="test",
    )
    # Declaration order preserved, not alphabetically sorted.
    assert classification.categories == [Category.SENSITIVE_ATTRIBUTE, Category.QUASI_IDENTIFIER]
    assert classification.matched_rules[0] == "rule_a"
    assert classification.categories[0] == Category.SENSITIVE_ATTRIBUTE


def test_classification_plural_fields_length_mismatch_rejected() -> None:
    with pytest.raises(ValidationError):
        Classification(
            field_name="x",
            categories=[Category.QUASI_IDENTIFIER],
            matched_rules=["a", "b"],
            matched_patterns=["pa", "pb"],
            domain_pack="test",
        )


def test_classification_matched_rules_and_patterns_length_mismatch_rejected() -> None:
    with pytest.raises(ValidationError):
        Classification(
            field_name="x",
            categories=[Category.QUASI_IDENTIFIER, Category.SENSITIVE_ATTRIBUTE],
            matched_rules=["a", "b"],
            matched_patterns=["pa"],
            domain_pack="test",
        )


def test_classification_unclassified_shape() -> None:
    """UNCLASSIFIED is a synthesized fallback, not tied to a real rule --
    matched_rules/matched_patterns are legitimately empty even though
    categories has one element."""
    classification = Classification(
        field_name="x",
        categories=[Category.UNCLASSIFIED],
        matched_rules=[],
        matched_patterns=[],
        domain_pack="test",
        confidence=0.0,
    )
    assert classification.categories == [Category.UNCLASSIFIED]
    assert classification.matched_rules == []
    assert classification.matched_patterns == []


def test_record_reassignment_raises_but_dict_mutation_does_not() -> None:
    """Documents the exact immutability boundary: frozen=True blocks
    reassigning a field, but does not deep-freeze a plain dict passed in."""
    record = Record(values={"name": "Ada"}, row_id=1)

    with pytest.raises(ValidationError):
        record.row_id = 2  # type: ignore[misc]

    # The mapping's own contents are NOT deep-frozen -- this is the
    # documented boundary, not a bug.
    mutable_dict = dict(record.values)
    mutable_dict["name"] = "mutated"
    assert mutable_dict["name"] == "mutated"


@given(
    st.dictionaries(
        st.text(alphabet=st.characters(whitelist_categories=("Ll",)), min_size=1, max_size=20),
        st.text(alphabet=st.characters(whitelist_categories=("Lu",)), min_size=2, max_size=40),
    )
)
def test_record_repr_never_leaks_a_value_substring(values: dict[str, str]) -> None:
    """Keys (lowercase letters), values (uppercase letters), and row_id
    (always digits) are drawn from three pairwise-disjoint alphabets, so a
    value can never coincidentally equal a substring of a key OR of
    row_id's rendered digits -- the repr legitimately displays both of
    those, so any overlap would produce a false positive rather than
    testing a real leak. (A digit-alphabet for values alone isn't enough:
    row_id is also rendered as digits, so a digit value could coincide
    with it -- caught by Hypothesis, fixed here.)

    Values need min_size=2, not 1: the static repr scaffold itself
    ("Record(row_id=...)") contains exactly one uppercase letter -- the
    'R' in "Record" -- so a single-character uppercase value like "R" can
    coincidentally match that static text, a false positive unrelated to
    any real leak. No two consecutive characters in the static scaffold
    are both uppercase, so min_size=2 makes that class of coincidence
    impossible -- also caught by Hypothesis, fixed here."""
    record = Record(values=values, row_id=1)
    rendered = repr(record)
    for value in values.values():
        assert value not in rendered
    assert str(record) == rendered


def test_record_repr_lists_field_names_but_not_values() -> None:
    record = Record(values={"ssn": "123-45-6789", "city": "London"}, row_id=7)
    rendered = repr(record)
    assert "ssn" in rendered
    assert "city" in rendered
    assert "123-45-6789" not in rendered
    assert "London" not in rendered


# --- CheckResult / CheckStatus / EstimatorNote (Phase 3) --------------------


def test_check_result_ok_requires_a_score() -> None:
    with pytest.raises(ValidationError, match="score is required"):
        CheckResult(name="k_anonymity", status=CheckStatus.OK, score=None)


def test_check_result_ok_score_out_of_range_rejected() -> None:
    with pytest.raises(ValidationError, match=r"must be in \[0, 1\]"):
        CheckResult(name="k_anonymity", status=CheckStatus.OK, score=1.5)


@pytest.mark.parametrize("status", [CheckStatus.COULD_NOT_RUN, CheckStatus.NOT_CONFIGURED])
def test_check_result_non_ok_must_not_carry_a_score(status: CheckStatus) -> None:
    with pytest.raises(ValidationError, match="must be None when status is"):
        CheckResult(name="k_anonymity", status=status, score=0.3)


def test_check_result_ok_with_score_zero_and_one_accepted() -> None:
    CheckResult(name="k_anonymity", status=CheckStatus.OK, score=0.0)
    CheckResult(name="k_anonymity", status=CheckStatus.OK, score=1.0)


def test_check_result_detail_rejects_a_nested_structure() -> None:
    """detail's type (dict[str, int | float | str]) is itself the
    enforcement mechanism for "counts, rates, and column names only" --
    there is no way to smuggle a group's actual value combination
    (a nested dict) through it."""
    with pytest.raises(ValidationError):
        CheckResult(
            name="k_anonymity",
            status=CheckStatus.OK,
            score=0.0,
            detail={"violating_group": {"age_band": "30-39"}},  # type: ignore[dict-item]
        )


def _estimator(**overrides: object) -> EstimatorNote:
    defaults: dict[str, object] = dict(
        estimator="uniform_sampling_fraction",
        assumptions=["Simple random sample from a population of 4,200,000."],
        parameters={"population_size": 4_200_000, "sampling_fraction": 2.38e-05},
    )
    defaults.update(overrides)
    return EstimatorNote(**defaults)  # type: ignore[arg-type]


def test_estimator_note_requires_non_empty_assumptions() -> None:
    with pytest.raises(ValidationError, match="assumptions must not be empty"):
        _estimator(assumptions=[])


def test_check_result_estimator_forbidden_unless_ok() -> None:
    with pytest.raises(ValidationError, match="estimator must be None"):
        CheckResult(
            name="journalist_risk",
            status=CheckStatus.NOT_CONFIGURED,
            score=None,
            estimator=_estimator(),
        )


def test_check_result_estimator_allowed_when_ok() -> None:
    result = CheckResult(
        name="journalist_risk", status=CheckStatus.OK, score=0.02, estimator=_estimator()
    )
    assert result.estimator is not None
    assert result.estimator.estimator == "uniform_sampling_fraction"


def test_check_result_estimator_none_by_default() -> None:
    """estimator is None is the reader-facing signal that a score is
    measured, not modelled (PHASE_3_PLAN.md section 5.3.1) -- k-anonymity,
    uniqueness, prosecutor and marketer risk never set it."""
    result = CheckResult(name="k_anonymity", status=CheckStatus.OK, score=0.1)
    assert result.estimator is None


# --- Structural guarantee: no value-carrying field on Field/Classification --
# (PHASE_4_PLAN.md section 9, item 1 -- pins docs/adr/0021's claim that NER
# landed as a Transform specifically because these two models cannot carry a
# cell value. A pinned, hand-audited field set, not a heuristic over field
# names/types: adding a field here must be a conscious, reviewed edit to
# this test, not something that passes by accident.)

_FIELD_ALLOWED_FIELDS = frozenset({"name", "dtype", "nullable", "position"})
_CLASSIFICATION_ALLOWED_FIELDS = frozenset(
    {"field_name", "categories", "matched_rules", "matched_patterns", "domain_pack", "confidence"}
)


def test_field_carries_no_value_bearing_field() -> None:
    assert set(Field.model_fields) == _FIELD_ALLOWED_FIELDS, (
        "Field gained or lost a field -- if this is a deliberate addition, confirm it "
        "cannot carry a cell value (docs/adr/0021) before updating this pinned set"
    )


def test_classification_carries_no_value_bearing_field() -> None:
    assert set(Classification.model_fields) == _CLASSIFICATION_ALLOWED_FIELDS, (
        "Classification gained or lost a field -- if this is a deliberate addition, "
        "confirm it cannot carry a cell value (docs/adr/0021) before updating this "
        "pinned set"
    )
