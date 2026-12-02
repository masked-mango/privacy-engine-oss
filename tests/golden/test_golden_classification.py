"""End-to-end golden-file test: Source -> TaxonomyClassifier, checked
field-for-field against a committed ground-truth fixture.

This is the concrete proof of the Phase 0 acceptance bar: both domain
packs classify correctly with no code change between them, and CSV/Parquet
produce identical classification (schema-extraction-through-classification,
not just category assignment -- dtype and position are checked too).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from privacy_engine.classify.classifier import TaxonomyClassifier
from privacy_engine.classify.taxonomy import load_taxonomy
from privacy_engine.core.models import Classification, Field
from privacy_engine.core.types import Source
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.io.sources.parquet import ParquetSource

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
GOLDEN_DIR = REPO_ROOT / "tests" / "golden"
DOMAINS_DIR = REPO_ROOT / "domains"


def _load_expected(name: str) -> list[dict[str, Any]]:
    payload = yaml.safe_load((GOLDEN_DIR / name).read_text())
    result: list[dict[str, Any]] = payload["expected"]
    return result


def _actual_rows(
    fields: list[Field], classifications: list[Classification]
) -> list[dict[str, Any]]:
    """The golden YAML's schema stays singular -- none of the three real
    domain packs use union_group yet, so categories[0]/matched_rules[0]
    is exactly the classification each field actually got. A plural
    golden-file schema is a deliberate future change, not a side effect
    of this migration."""
    by_name = {field.name: field for field in fields}
    rows = []
    for c in classifications:
        field = by_name[c.field_name]
        rows.append(
            {
                "field_name": c.field_name,
                "dtype": field.dtype.value,
                "position": field.position,
                "category": c.categories[0].value,
                "matched_rule": c.matched_rules[0] if c.matched_rules else None,
                "matched_pattern": c.matched_patterns[0] if c.matched_patterns else None,
            }
        )
    return rows


def _classify(source: Source, domain_pack: str) -> list[Classification]:
    taxonomy_path = DOMAINS_DIR / domain_pack / "taxonomy.yaml"
    taxonomy = load_taxonomy(taxonomy_path)
    classifier = TaxonomyClassifier(taxonomy, taxonomy_path=str(taxonomy_path))
    return classifier.classify(source.read_schema())


@pytest.mark.parametrize(
    "source",
    [
        CsvSource(FIXTURES_DIR / "golden_insurance.csv"),
        ParquetSource(FIXTURES_DIR / "golden_insurance.parquet"),
    ],
    ids=["csv", "parquet"],
)
def test_insurance_golden_dataset_matches_ground_truth(source: Source) -> None:
    classifications = _classify(source, "insurance")
    fields = source.read_schema()
    actual = _actual_rows(fields, classifications)
    expected = _load_expected("expected_classifications_insurance.yaml")
    assert actual == expected


def test_hr_golden_dataset_matches_ground_truth() -> None:
    source = CsvSource(FIXTURES_DIR / "golden_hr.csv")
    classifications = _classify(source, "hr")
    fields = source.read_schema()
    actual = _actual_rows(fields, classifications)
    expected = _load_expected("expected_classifications_hr.yaml")
    assert actual == expected


def test_healthcare_golden_dataset_matches_ground_truth() -> None:
    """Phase 2 Step 1's domain-agnosticism proof, third pack: onboarded
    with zero code changes, same as insurance -> hr in Phase 0."""
    source = CsvSource(FIXTURES_DIR / "golden_healthcare.csv")
    classifications = _classify(source, "healthcare")
    fields = source.read_schema()
    actual = _actual_rows(fields, classifications)
    expected = _load_expected("expected_classifications_healthcare.yaml")
    assert actual == expected


def test_insurance_and_hr_use_the_identical_classifier_implementation() -> None:
    """The domain-agnosticism proof: same TaxonomyClassifier class, only
    the YAML taxonomy and the input data differ."""
    insurance_source = CsvSource(FIXTURES_DIR / "golden_insurance.csv")
    hr_source = CsvSource(FIXTURES_DIR / "golden_hr.csv")
    healthcare_source = CsvSource(FIXTURES_DIR / "golden_healthcare.csv")

    insurance_taxonomy = load_taxonomy(DOMAINS_DIR / "insurance" / "taxonomy.yaml")
    hr_taxonomy = load_taxonomy(DOMAINS_DIR / "hr" / "taxonomy.yaml")
    healthcare_taxonomy = load_taxonomy(DOMAINS_DIR / "healthcare" / "taxonomy.yaml")

    insurance_classifier = TaxonomyClassifier(insurance_taxonomy)
    hr_classifier = TaxonomyClassifier(hr_taxonomy)
    healthcare_classifier = TaxonomyClassifier(healthcare_taxonomy)

    assert type(insurance_classifier) is type(hr_classifier) is type(healthcare_classifier)

    insurance_results = insurance_classifier.classify(insurance_source.read_schema())
    hr_results = hr_classifier.classify(hr_source.read_schema())
    healthcare_results = healthcare_classifier.classify(healthcare_source.read_schema())

    assert insurance_classifier.domain_pack == "insurance"
    assert hr_classifier.domain_pack == "hr"
    assert healthcare_classifier.domain_pack == "healthcare"
    assert len(insurance_results) == 16
    assert len(hr_results) == 5
    assert len(healthcare_results) == 15
