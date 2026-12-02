from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.classify.matcher import AmbiguousMatchError, find_best_matches
from privacy_engine.classify.taxonomy import MatchType, TaxonomyRule
from privacy_engine.core.models import Category

_field_names = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Nd"), whitelist_characters="_"),
    min_size=1,
    max_size=15,
)
_patterns = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Nd"), whitelist_characters="_"),
    min_size=1,
    max_size=10,
)
_categories = st.sampled_from(list(Category)).filter(lambda c: c != Category.UNCLASSIFIED)
_match_types = st.sampled_from(
    [MatchType.EXACT, MatchType.SUBSTRING]
)  # avoid regex-metachar flakiness


def _rules_strategy() -> st.SearchStrategy[list[TaxonomyRule]]:
    def make_rule(i: int, category: Category, match_type: MatchType, pattern: str) -> TaxonomyRule:
        return TaxonomyRule(
            id=f"rule_{i}",
            category=category,
            match_type=match_type,
            pattern=pattern,
            case_sensitive=False,
            description="property-test rule",
        )

    return st.lists(
        st.tuples(_categories, _match_types, _patterns),
        min_size=0,
        max_size=6,
    ).map(lambda specs: [make_rule(i, cat, mt, pat) for i, (cat, mt, pat) in enumerate(specs)])


@given(name=_field_names, rules=_rules_strategy())
def test_result_is_empty_or_every_rule_from_the_input_set(
    name: str, rules: list[TaxonomyRule]
) -> None:
    try:
        result = find_best_matches(name, rules)
    except AmbiguousMatchError:
        return  # a legitimate outcome, not a violation of this property
    assert all(r in rules for r in result)


@given(name=_field_names, rules=_rules_strategy())
def test_exact_match_is_never_overridden_by_substring_match(
    name: str, rules: list[TaxonomyRule]
) -> None:
    try:
        result = find_best_matches(name, rules)
    except AmbiguousMatchError:
        return
    exact_rules = [r for r in rules if r.match_type == MatchType.EXACT and r.pattern == name]
    if exact_rules and result:
        assert all(r.match_type == MatchType.EXACT for r in result)


@given(name=_field_names, rules=_rules_strategy())
def test_matching_is_deterministic_across_repeated_calls(
    name: str, rules: list[TaxonomyRule]
) -> None:
    def run() -> tuple[str, str]:
        try:
            result = find_best_matches(name, rules)
        except AmbiguousMatchError as exc:
            return ("ambiguous", ",".join(sorted(r.id for r in exc.rules)))
        return ("ok", ",".join(sorted(r.id for r in result)))

    first = run()
    second = run()
    third = run()
    assert first == second == third
