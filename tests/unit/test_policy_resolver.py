import datetime as dt

import pytest

from privacy_engine.core.errors import PolicyError
from privacy_engine.core.models import Category, Classification
from privacy_engine.policy.resolver import _ACTION_RANK, resolve_action
from privacy_engine.policy.schema import (
    Justification,
    Policy,
    PolicyRule,
    SuppressRareConfig,
    TransformLevel,
)
from privacy_engine.transforms.registry import REGISTRY


def _classification(
    field_name: str,
    categories: list[Category],
    matched_rules: list[str],
) -> Classification:
    return Classification(
        field_name=field_name,
        categories=categories,
        matched_rules=matched_rules,
        matched_patterns=["p"] * len(matched_rules),
        domain_pack="test",
        confidence=1.0 if matched_rules else 0.0,
    )


def _ladder(action: str, config: dict[str, object] | None = None) -> PolicyRule:
    return PolicyRule(levels=[TransformLevel(action=action, config=config or {})])


_MINIMAL_VALIDATION: dict[str, object] = {
    "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
    "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
}


def _policy(rules: dict[str, PolicyRule] | None = None, **extra: object) -> Policy:
    category_fallback = {
        Category.DIRECT_IDENTIFIER: _ladder("suppress_column"),
        Category.QUASI_IDENTIFIER: _ladder("suppress_column"),
        Category.SENSITIVE_ATTRIBUTE: _ladder("suppress_column"),
        Category.FREE_TEXT: _ladder("suppress_column"),
        Category.SPECIAL_CATEGORY: _ladder("suppress_column"),
        Category.NON_SENSITIVE: _ladder("passthrough"),
        Category.UNCLASSIFIED: _ladder("suppress_column"),
    }
    extra.setdefault("validation", _MINIMAL_VALIDATION)
    return Policy(
        version=1,
        domain="test",
        rules=rules or {},
        category_fallback=category_fallback,
        **extra,  # type: ignore[arg-type]
    )


# --- single-category behavior, mirroring transforms/resolver.py's old suite -------


def test_rule_id_hit_wins_over_category() -> None:
    policy = _policy(rules={"salary_or_premium": _ladder("generalise_numeric_band")})
    c = _classification("salary", [Category.SENSITIVE_ATTRIBUTE], ["salary_or_premium"])
    level, resolved_by, _ = resolve_action(c, policy)
    assert level.action == "generalise_numeric_band"
    assert resolved_by == "rule:salary_or_premium"


def test_rule_id_miss_falls_through_to_category() -> None:
    policy = _policy(rules={"unrelated_rule": _ladder("passthrough")})
    c = _classification("dob", [Category.QUASI_IDENTIFIER], ["dob_exact"])
    level, resolved_by, _ = resolve_action(c, policy)
    assert level.action == "suppress_column"
    assert resolved_by == "category_fallback:quasi_identifier"


def test_unclassified_falls_through_to_category_fallback() -> None:
    policy = _policy()
    c = _classification("x", [Category.UNCLASSIFIED], [])
    level, resolved_by, _ = resolve_action(c, policy)
    assert level.action == "suppress_column"
    assert resolved_by == "category_fallback:unclassified"


def test_field_overrides_applied_only_for_the_overridden_field() -> None:
    rule = PolicyRule(
        levels=[TransformLevel(action="generalise_numeric_band", config={"breaks": [1, 2, 3]})],
        field_overrides={"premium": {"breaks": [10, 20, 30]}},
    )
    policy = _policy(rules={"salary_or_premium": rule})

    salary = _classification("salary", [Category.SENSITIVE_ATTRIBUTE], ["salary_or_premium"])
    premium = _classification("premium", [Category.SENSITIVE_ATTRIBUTE], ["salary_or_premium"])

    salary_level, _, _ = resolve_action(salary, policy)
    premium_level, _, _ = resolve_action(premium, policy)

    assert salary_level.config["breaks"] == [1, 2, 3]
    assert premium_level.config["breaks"] == [10, 20, 30]


def test_level_index_beyond_declared_levels_raises() -> None:
    policy = _policy(rules={"some_rule": _ladder("suppress_column")})
    c = _classification("email", [Category.DIRECT_IDENTIFIER], ["some_rule"])
    with pytest.raises(PolicyError, match="level 1 not declared"):
        resolve_action(c, policy, level_index=1)


# --- multi-category resolution -----------------------------------------------


def test_lowest_rank_wins_no_tie() -> None:
    """A field matched by two rules: one resolves to suppress_column
    (rank 0), the other to passthrough (rank 2) -- suppress_column wins,
    the more protective outcome."""
    policy = _policy(
        rules={
            "special_rule": _ladder("suppress_column"),
            "quasi_rule": _ladder("passthrough"),
        }
    )
    c = _classification(
        "condition",
        [Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER],
        ["special_rule", "quasi_rule"],
    )
    level, resolved_by, _ = resolve_action(c, policy)
    assert level.action == "suppress_column"
    assert resolved_by == "rule:special_rule"


def test_rank_tie_different_action_raises_naming_both() -> None:
    policy = _policy(
        rules={
            "rule_a": _ladder("generalise_date"),
            "rule_b": _ladder("pseudonymise"),
        }
    )
    c = _classification(
        "condition", [Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER], ["rule_a", "rule_b"]
    )
    with pytest.raises(PolicyError) as exc_info:
        resolve_action(c, policy)
    assert "rule:rule_a" in str(exc_info.value)
    assert "rule:rule_b" in str(exc_info.value)


def test_rank_tie_same_action_different_config_raises() -> None:
    policy = _policy(
        rules={
            "rule_a": _ladder("generalise_date", {"granularity": "month"}),
            "rule_b": _ladder("generalise_date", {"granularity": "year"}),
        }
    )
    c = _classification(
        "condition", [Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER], ["rule_a", "rule_b"]
    )
    with pytest.raises(PolicyError, match="different config"):
        resolve_action(c, policy)


def test_rank_tie_same_action_same_config_resolves_first_by_sorted_provenance() -> None:
    policy = _policy(
        rules={
            "z_rule": _ladder("generalise_date", {"granularity": "month"}),
            "a_rule": _ladder("generalise_date", {"granularity": "month"}),
        }
    )
    c = _classification(
        "condition", [Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER], ["z_rule", "a_rule"]
    )
    level, resolved_by, _ = resolve_action(c, policy)
    assert level.action == "generalise_date"
    assert resolved_by == "rule:a_rule"  # "rule:a_rule" sorts before "rule:z_rule"


def test_unranked_action_raises_naming_the_action_and_field() -> None:
    policy = _policy(rules={"weird_rule": _ladder("not_a_real_action")})
    c = _classification("x", [Category.QUASI_IDENTIFIER], ["weird_rule"])
    with pytest.raises(PolicyError) as exc_info:
        resolve_action(c, policy)
    assert "not_a_real_action" in str(exc_info.value)
    assert "x" in str(exc_info.value)


def test_resolution_is_order_independent() -> None:
    """Shuffling which candidate is 'first' never changes the resolved
    action, nor whether resolution raises -- the winner is picked by
    rank/config, not list position (except the documented, deterministic
    sorted-provenance tie-break)."""
    policy = _policy(
        rules={
            "rule_a": _ladder("suppress_column"),
            "rule_b": _ladder("passthrough"),
            "rule_c": _ladder("pseudonymise"),
        }
    )
    forward = _classification(
        "x",
        [Category.SPECIAL_CATEGORY, Category.QUASI_IDENTIFIER, Category.SENSITIVE_ATTRIBUTE],
        ["rule_a", "rule_b", "rule_c"],
    )
    reversed_c = _classification(
        "x",
        [Category.SENSITIVE_ATTRIBUTE, Category.QUASI_IDENTIFIER, Category.SPECIAL_CATEGORY],
        ["rule_c", "rule_b", "rule_a"],
    )
    level_a, by_a, _ = resolve_action(forward, policy)
    level_b, by_b, _ = resolve_action(reversed_c, policy)
    assert (level_a.action, by_a) == (level_b.action, by_b) == ("suppress_column", "rule:rule_a")


def test_suppress_rare_config_survives_on_the_policy_object() -> None:
    """Sanity check that _policy()'s **extra passthrough works, exercised
    since no other test in this file sets suppress_rare."""
    policy = _policy(suppress_rare=SuppressRareConfig(k=5, quasi_id_rules=["dob_exact"]))
    assert policy.suppress_rare is not None
    assert policy.suppress_rare.k == 5


# --- justification threading -------------------------------------------------


def _justification() -> Justification:
    return Justification(
        article_6_basis="Art. 6(1)(f) legitimate interests",
        article_9_condition="Art. 9(2)(h) health or social care management",
        author="i.ema",
        recorded_on=dt.date(2026, 8, 10),
        note="Agreed with the DPO.",
    )


def test_winning_candidates_justification_is_returned() -> None:
    rule = PolicyRule(
        levels=[TransformLevel(action="generalise_date")], justification=_justification()
    )
    policy = _policy(rules={"cond": rule})
    c = _classification("condition", [Category.SPECIAL_CATEGORY], ["cond"])
    _, resolved_by, justification = resolve_action(c, policy)
    assert resolved_by == "rule:cond"
    assert justification is not None
    assert justification.author == "i.ema"


def test_no_justification_on_a_plain_candidate_returns_none() -> None:
    policy = _policy(rules={"email_exact": _ladder("pseudonymise")})
    c = _classification("email", [Category.DIRECT_IDENTIFIER], ["email_exact"])
    _, _, justification = resolve_action(c, policy)
    assert justification is None


# --- rank table totality ------------------------------------------------


def test_rank_table_covers_every_action_in_the_registry() -> None:
    """A Phase 3 transform registered in transforms/registry.py but not
    added to _ACTION_RANK would silently be unrankable at resolve time --
    caught here at the source, not only by policy/validator.py's
    rank-totality-over-a-real-policy check, which can only see actions a
    real policy.yaml happens to use."""
    assert set(REGISTRY.keys()) == set(_ACTION_RANK.keys())
