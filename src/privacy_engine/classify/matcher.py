"""Pure, deterministic field-name matching against a taxonomy's rules.

No I/O, no logging, no global state -- easy to property-test in isolation.

Precedence when multiple rules match one field: exact > regex > substring.
An exact match is unambiguous author intent; substring is the loosest and
most accident-prone (e.g. a "notes" substring rule would also match a
hypothetical "footnotes_id" direct-identifier field), so a tighter rule
must be able to override a looser one for the same field.

Ambiguity -- multiple rules in the SAME highest-precedence tier that
disagree on category, without a shared union_group -- is evaluated against
the actual field being classified, not via a general static analysis of
the whole rule set (see classify/taxonomy.py's module docstring for why:
regex-overlap analysis is not something a generic pairwise algorithm
should attempt). find_best_matches raises AmbiguousMatchError when this
happens; classify/classifier.py translates that into a TaxonomyError with
taxonomy-level context. When same-tier rules DO share a union_group, their
distinct categories are unioned instead -- the deliberate multi-category
mechanism, see docs/adr/0013.
"""

from __future__ import annotations

import re

from privacy_engine.classify.taxonomy import MatchType, TaxonomyRule
from privacy_engine.core.models import Category

_TIER_ORDER: dict[MatchType, int] = {
    MatchType.EXACT: 0,
    MatchType.REGEX: 1,
    MatchType.SUBSTRING: 2,
}


class AmbiguousMatchError(Exception):
    """Raised by find_best_matches when the highest-precedence tier for a
    field contains multiple rules that disagree on category without all
    sharing one union_group.

    Not a PrivacyEngineError -- this module has no knowledge of taxonomy
    file paths or the engine's error hierarchy. classify/classifier.py
    catches this and raises TaxonomyError with that context.
    """

    def __init__(self, field_name: str, rules: list[TaxonomyRule]) -> None:
        self.field_name = field_name
        self.rules = rules
        rule_ids = ", ".join(rule.id for rule in rules)
        super().__init__(
            f"ambiguous match for field {field_name!r}: rules [{rule_ids}] disagree on category"
        )


def _rule_matches(name: str, rule: TaxonomyRule) -> bool:
    if rule.match_type == MatchType.REGEX:
        flags = 0 if rule.case_sensitive else re.IGNORECASE
        return re.search(rule.pattern, name, flags) is not None

    candidate = name if rule.case_sensitive else name.lower()
    pattern = rule.pattern if rule.case_sensitive else rule.pattern.lower()
    if rule.match_type == MatchType.EXACT:
        return candidate == pattern
    if rule.match_type == MatchType.SUBSTRING:
        return pattern in candidate
    raise AssertionError(f"unhandled match_type: {rule.match_type!r}")  # exhaustive enum


def find_matches(name: str, rules: list[TaxonomyRule]) -> list[TaxonomyRule]:
    """Every rule that matches `name`, in declaration order. Not just the
    winner -- callers that need tier-grouping (find_best_matches, and any
    future caller) build on this rather than re-implementing matching."""
    return [rule for rule in rules if _rule_matches(name, rule)]


def find_best_matches(name: str, rules: list[TaxonomyRule]) -> list[TaxonomyRule]:
    """Every rule contributing a category for `name`, restricted to the
    single highest-precedence tier -- tier precedence fully excludes lower
    tiers (docs/adr/0013). Returns an empty list if nothing matches.

    Within that tier: rules sharing a category collapse to the
    first-declared one (a harmless duplicate). Rules disagreeing on
    category are returned together ONLY if every disagreeing rule shares
    the same non-empty union_group -- the deliberate multi-category
    mechanism (taxonomy.yaml's union_group marker, validated at load time
    by Taxonomy._union_groups_valid). Disagreeing rules that do not all
    share one union_group raise AmbiguousMatchError -- unioning is opt-in,
    not automatic for any same-tier disagreement.

    Result order is the tier's declaration order (dict insertion order of
    first appearance per category), not sorted -- callers needing a
    canonical order sort explicitly (CLAUDE.md section 4).
    """
    matches = find_matches(name, rules)
    if not matches:
        return []

    best_tier = min(_TIER_ORDER[rule.match_type] for rule in matches)
    top_tier = [rule for rule in matches if _TIER_ORDER[rule.match_type] == best_tier]

    by_category: dict[Category, TaxonomyRule] = {}
    for rule in top_tier:
        by_category.setdefault(rule.category, rule)

    winners = list(by_category.values())
    if len(winners) <= 1:
        return winners

    union_groups = {rule.union_group for rule in winners}
    if None in union_groups or len(union_groups) > 1:
        raise AmbiguousMatchError(field_name=name, rules=winners)

    return winners
