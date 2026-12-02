import pytest

from privacy_engine.classify.matcher import AmbiguousMatchError, find_best_matches, find_matches
from privacy_engine.classify.taxonomy import MatchType, TaxonomyRule
from privacy_engine.core.models import Category


def _rule(
    id: str,
    category: Category,
    match_type: MatchType,
    pattern: str,
    case_sensitive: bool = False,
    union_group: str | None = None,
) -> TaxonomyRule:
    return TaxonomyRule(
        id=id,
        category=category,
        match_type=match_type,
        pattern=pattern,
        case_sensitive=case_sensitive,
        description="test rule",
        union_group=union_group,
    )


def test_no_match_returns_empty_list() -> None:
    rules = [_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "policy_number")]
    assert find_best_matches("unrelated_field", rules) == []
    assert find_matches("unrelated_field", rules) == []


def test_exact_match() -> None:
    rules = [_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")]
    [result] = find_best_matches("email", rules)
    assert result.id == "r1"


def test_case_insensitive_by_default() -> None:
    rules = [_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")]
    [result] = find_best_matches("EMAIL", rules)
    assert result.id == "r1"


def test_case_sensitive_rule_rejects_different_case() -> None:
    rules = [_rule("r1", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "Email", case_sensitive=True)]
    assert find_best_matches("email", rules) == []
    assert [r.id for r in find_best_matches("Email", rules)] == ["r1"]


def test_substring_match() -> None:
    rules = [_rule("r1", Category.FREE_TEXT, MatchType.SUBSTRING, "notes")]
    [result] = find_best_matches("adjuster_notes", rules)
    assert result.id == "r1"


def test_regex_match() -> None:
    rules = [_rule("r1", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r"^(salary|premium)$")]
    assert find_best_matches("salary", rules) != []
    assert find_best_matches("premium", rules) != []
    assert find_best_matches("salary_band", rules) == []


def test_exact_beats_substring_even_with_different_category() -> None:
    exact = _rule("exact_email", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")
    loose_substring = _rule(
        "mail_substring", Category.QUASI_IDENTIFIER, MatchType.SUBSTRING, "mail"
    )
    rules = [exact, loose_substring]

    matches = find_matches("email", rules)
    assert {m.id for m in matches} == {"exact_email", "mail_substring"}

    [winner] = find_best_matches("email", rules)
    assert winner.id == "exact_email"
    assert winner.category == Category.DIRECT_IDENTIFIER


def test_exact_beats_regex() -> None:
    exact = _rule("exact_r", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "salary")
    regex = _rule("regex_r", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r"^sal.*$")
    [winner] = find_best_matches("salary", [exact, regex])
    assert winner.id == "exact_r"


def test_regex_beats_substring() -> None:
    regex = _rule("regex_r", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r"^salary$")
    substring = _rule("substring_r", Category.FREE_TEXT, MatchType.SUBSTRING, "sal")
    [winner] = find_best_matches("salary", [regex, substring])
    assert winner.id == "regex_r"


def test_same_tier_same_category_duplicate_collapses_to_first_declared() -> None:
    first = _rule("first", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")
    second = _rule("second", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email")
    [winner] = find_best_matches("email", [first, second])
    assert winner.id == "first"


def test_same_tier_different_category_unmarked_raises_ambiguous_match_error() -> None:
    first = _rule("first", Category.DIRECT_IDENTIFIER, MatchType.REGEX, r"^customer_.*$")
    second = _rule("second", Category.SENSITIVE_ATTRIBUTE, MatchType.REGEX, r".*email.*")
    with pytest.raises(AmbiguousMatchError) as exc_info:
        find_best_matches("customer_email", [first, second])
    assert exc_info.value.field_name == "customer_email"
    assert {r.id for r in exc_info.value.rules} == {"first", "second"}


# --- union_group (multi-category) --------------------------------------------


def test_shared_union_group_unions_categories() -> None:
    special = _rule(
        "condition_special",
        Category.SPECIAL_CATEGORY,
        MatchType.EXACT,
        "condition",
        union_group="g",
    )
    quasi = _rule(
        "condition_qi", Category.QUASI_IDENTIFIER, MatchType.EXACT, "condition", union_group="g"
    )
    result = find_best_matches("condition", [special, quasi])
    assert {r.id for r in result} == {"condition_special", "condition_qi"}
    assert {r.category for r in result} == {Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER}


def test_disagreeing_but_different_union_groups_still_raises() -> None:
    """A shared union_group is required across ALL disagreeing rules --
    partially-marked disagreement is not a union, it's a bug (one rule
    forgot the group, or two authors picked different names by
    accident)."""
    first = _rule(
        "first", Category.SPECIAL_CATEGORY, MatchType.EXACT, "condition", union_group="g1"
    )
    second = _rule(
        "second", Category.QUASI_IDENTIFIER, MatchType.EXACT, "condition", union_group="g2"
    )
    with pytest.raises(AmbiguousMatchError):
        find_best_matches("condition", [first, second])


def test_one_marked_one_unmarked_still_raises() -> None:
    first = _rule("first", Category.SPECIAL_CATEGORY, MatchType.EXACT, "condition", union_group="g")
    second = _rule("second", Category.QUASI_IDENTIFIER, MatchType.EXACT, "condition")
    with pytest.raises(AmbiguousMatchError):
        find_best_matches("condition", [first, second])


def test_cross_tier_precedence_unaffected_by_union_group() -> None:
    """A union_group on a lower-tier rule does NOT make it survive against
    a higher-tier winner -- tier exclusion happens before union_group is
    even consulted, matching the exact-beats-substring precedent above."""
    exact = _rule(
        "exact_email", Category.DIRECT_IDENTIFIER, MatchType.EXACT, "email", union_group="g"
    )
    loose_substring = _rule(
        "mail_substring",
        Category.QUASI_IDENTIFIER,
        MatchType.SUBSTRING,
        "mail",
        union_group="g",
    )
    result = find_best_matches("email", [exact, loose_substring])
    assert [r.id for r in result] == ["exact_email"]
