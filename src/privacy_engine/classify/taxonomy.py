"""Loading and validating taxonomy YAML into typed, checked models.

Uses yaml.safe_load only (CLAUDE.md section 10: never yaml.load). Every
failure -- unreadable file, malformed YAML, schema-invalid rules -- is
wrapped as TaxonomyError so callers only ever catch PrivacyEngineError
subclasses, never a raw yaml.YAMLError or pydantic.ValidationError.
"""

from __future__ import annotations

import re
from enum import Enum
from pathlib import Path

import yaml
from pydantic import BaseModel, ValidationError, field_validator, model_validator

from privacy_engine.core.errors import TaxonomyError
from privacy_engine.core.models import Category


class MatchType(str, Enum):
    EXACT = "exact"
    SUBSTRING = "substring"
    REGEX = "regex"


class TaxonomyRule(BaseModel):
    id: str
    category: Category
    match_type: MatchType
    pattern: str
    case_sensitive: bool = False
    description: str
    union_group: str | None = None
    """Marks this rule as participating in a multi-category union: rules
    sharing the same non-empty union_group, in the same match_type tier,
    contribute ALL their distinct categories to a field they jointly
    match, instead of the classifier raising AmbiguousMatchError for
    same-tier rules that disagree on category (classify/matcher.py). See
    Taxonomy._union_groups_valid for the shape every group must satisfy,
    and docs/adr/0013 for why unioning is opt-in (a marker) rather than
    automatic for any same-tier disagreement."""

    @field_validator("category")
    @classmethod
    def _category_not_unclassified(cls, value: Category) -> Category:
        if value == Category.UNCLASSIFIED:
            raise ValueError(
                "taxonomy rules may not declare category=unclassified; "
                "unclassified is derived automatically for unmatched fields"
            )
        return value

    @field_validator("pattern")
    @classmethod
    def _pattern_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("pattern must not be empty")
        return value

    @model_validator(mode="after")
    def _regex_pattern_compiles(self) -> TaxonomyRule:
        if self.match_type == MatchType.REGEX:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex pattern {self.pattern!r}: {exc}") from exc
        return self


class Taxonomy(BaseModel):
    version: int
    domain: str
    rules: list[TaxonomyRule]

    @field_validator("rules")
    @classmethod
    def _unique_rule_ids(cls, rules: list[TaxonomyRule]) -> list[TaxonomyRule]:
        ids = [rule.id for rule in rules]
        if len(ids) != len(set(ids)):
            duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
            raise ValueError(f"duplicate rule ids: {duplicates}")
        return rules

    @model_validator(mode="after")
    def _no_obvious_exact_conflicts(self) -> Taxonomy:
        """Reject two EXACT rules with the same normalized literal pattern
        but different categories -- a plain string-equality check, safe to
        do generically -- UNLESS both declare the same non-empty
        union_group, which is now the deliberate multi-category mechanism
        (docs/adr/0013), not an authoring accident. Two rules that collide
        without a shared union_group are still rejected: the
        copy-paste-with-wrong-category mistake this validator exists to
        catch is unaffected by adding the union_group escape hatch.

        Regex-vs-regex (or regex-vs-substring) overlap is deliberately NOT
        attempted here -- see classify/matcher.py's module docstring: two
        arbitrary regexes can match the same string, or not, and a generic
        pairwise algorithm cannot decide that safely. That class of
        conflict is instead resolved per real field at classification time
        (find_best_matches / AmbiguousMatchError), grounded in the field
        actually being classified rather than a hypothetical worst case
        over the whole rule space.
        """
        seen: dict[str, TaxonomyRule] = {}
        for rule in self.rules:
            if rule.match_type != MatchType.EXACT:
                continue
            normalized = rule.pattern if rule.case_sensitive else rule.pattern.lower()
            key = f"{normalized}\0{rule.case_sensitive}"
            prior = seen.get(key)
            if prior is not None and prior.category != rule.category:
                same_union_group = (
                    rule.union_group is not None and rule.union_group == prior.union_group
                )
                if not same_union_group:
                    raise ValueError(
                        f"exact rules {prior.id!r} and {rule.id!r} both match pattern "
                        f"{rule.pattern!r} but disagree on category "
                        f"({prior.category.value!r} vs {rule.category.value!r}) "
                        "and do not share a union_group"
                    )
            seen[key] = rule
        return self

    @model_validator(mode="after")
    def _union_groups_valid(self) -> Taxonomy:
        """Every union_group named by at least one rule must satisfy all
        three conditions (PHASE_2_PLAN.md section 2):

        (1) at least two participating rules -- a marker with one
            participant unions nothing, almost always a typo in the
            partner rule's group name;
        (2) at least two distinct categories among its participants -- a
            group whose members all carry the same category resolves to a
            single category, so the marker changes no behaviour while
            telling every future reader something multi-category is
            happening, and it bypasses the same-category-duplicate
            collapse path where that case actually belongs;
        (3) exactly one match_type tier among its participants -- tier
            precedence still fully excludes lower tiers (docs/adr/0013), so
            a cross-tier group cannot do what its author intends and must
            say so at load rather than silently under-delivering.
        """
        groups: dict[str, list[TaxonomyRule]] = {}
        for rule in self.rules:
            if rule.union_group is not None:
                groups.setdefault(rule.union_group, []).append(rule)

        for group_name, participants in groups.items():
            if len(participants) < 2:
                raise ValueError(
                    f"union_group {group_name!r} has only one participant "
                    f"({participants[0].id!r}) -- a union needs at least two rules"
                )
            categories = {r.category for r in participants}
            if len(categories) < 2:
                raise ValueError(
                    f"union_group {group_name!r} spans only one category "
                    f"({next(iter(categories)).value!r}) -- a union needs at least "
                    "two distinct categories, or the marker is misleading"
                )
            tiers = {r.match_type for r in participants}
            if len(tiers) > 1:
                tier_desc = ", ".join(sorted(t.value for t in tiers))
                raise ValueError(
                    f"union_group {group_name!r} spans more than one match_type "
                    f"tier ({tier_desc}) -- all participants must share one tier"
                )
        return self


def load_taxonomy(path: Path) -> Taxonomy:
    try:
        raw = path.read_text()
    except OSError as exc:
        raise TaxonomyError(str(path), f"could not read file: {exc}") from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise TaxonomyError(str(path), f"malformed YAML: {exc}") from exc

    if not isinstance(loaded, dict):
        raise TaxonomyError(str(path), "taxonomy file must contain a YAML mapping")

    try:
        return Taxonomy.model_validate(loaded)
    except ValidationError as exc:
        raise TaxonomyError(str(path), str(exc)) from exc
