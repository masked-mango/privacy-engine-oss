"""The Classifier protocol implementation: pattern-driven, taxonomy-YAML-backed."""

from __future__ import annotations

from privacy_engine.classify.matcher import AmbiguousMatchError, find_best_matches
from privacy_engine.classify.taxonomy import Taxonomy
from privacy_engine.core.errors import TaxonomyError
from privacy_engine.core.models import Category, Classification, Field


class TaxonomyClassifier:
    """Constructed with an already-loaded, already-validated Taxonomy --
    loading/validation happens in classify/taxonomy.py, kept separate so
    this class has zero YAML/IO concerns."""

    def __init__(self, taxonomy: Taxonomy, *, taxonomy_path: str | None = None) -> None:
        self._taxonomy = taxonomy
        self._taxonomy_path = taxonomy_path or f"domain pack {taxonomy.domain!r}"

    @property
    def domain_pack(self) -> str:
        return self._taxonomy.domain

    def classify(self, fields: list[Field]) -> list[Classification]:
        results: list[Classification] = []
        for field in sorted(fields, key=lambda f: f.position):
            results.append(self._classify_one(field))
        return results

    def _classify_one(self, field: Field) -> Classification:
        try:
            rules = find_best_matches(field.name, self._taxonomy.rules)
        except AmbiguousMatchError as exc:
            rule_ids = ", ".join(r.id for r in exc.rules)
            raise TaxonomyError(
                self._taxonomy_path,
                f"ambiguous classification for field {field.name!r}: "
                f"rules [{rule_ids}] disagree on category",
            ) from exc

        if not rules:
            return Classification(
                field_name=field.name,
                categories=[Category.UNCLASSIFIED],
                matched_rules=[],
                matched_patterns=[],
                domain_pack=self._taxonomy.domain,
                confidence=0.0,
            )

        return Classification(
            field_name=field.name,
            categories=[rule.category for rule in rules],
            matched_rules=[rule.id for rule in rules],
            matched_patterns=[rule.pattern for rule in rules],
            domain_pack=self._taxonomy.domain,
            confidence=1.0,
        )
