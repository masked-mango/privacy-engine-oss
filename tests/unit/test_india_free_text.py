"""india_customer free-text recognisers, corpus and the redaction floor
(docs/adr/0049)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from privacy_engine.classify.taxonomy import load_taxonomy
from privacy_engine.core.errors import PolicyError
from privacy_engine.policy.loader import load_policy
from privacy_engine.policy.schema import TransformLevel
from privacy_engine.policy.validator import validate_policy_against_taxonomy
from privacy_engine.transforms.recognizers import load_recognizers, recognizer_set_hash
from privacy_engine.transforms.redact import load_redaction_benchmarks

REPO_ROOT = Path(__file__).resolve().parents[2]
PACK = REPO_ROOT / "domains" / "india_customer"
FIXTURES = REPO_ROOT / "tests" / "fixtures"


def _matches(entity: str, text: str) -> bool:
    config = load_recognizers(PACK / "recognizers.yaml")
    assert config is not None
    definition = next(r for r in config.recognizers if r.entity == entity)
    return any(re.search(p.regex, text, re.IGNORECASE) for p in definition.patterns)


@pytest.mark.parametrize(
    ("entity", "text"),
    [
        ("IN_AADHAAR", "id 1234 5678 9012 ok"),
        ("IN_AADHAAR", "id 123456789012"),
        ("IN_PAN", "pan abcxd1234e"),
        ("IN_MOBILE", "call +91 5123456789"),
        ("IN_MOBILE", "mob 51234 56789"),
    ],
)
def test_recogniser_matches_supported_formats(entity: str, text: str) -> None:
    assert _matches(entity, text)


@pytest.mark.parametrize("entity", ["IN_AADHAAR", "IN_PAN", "IN_MOBILE"])
def test_recogniser_ignores_ordinary_short_numbers(entity: str) -> None:
    assert not _matches(entity, "claim 4821 was paid in 30 days")


def test_corpus_identifiers_cannot_belong_to_anyone() -> None:
    documents = json.loads((FIXTURES / "redaction_corpus_india.json").read_text())
    for doc in documents:
        for span in doc["spans"]:
            value = doc["text"][span["start"] : span["end"]]
            digits = re.sub(r"\D", "", value)
            if span["entity_type"] == "IN_AADHAAR":
                assert digits.startswith("1")
            elif span["entity_type"] == "IN_PAN":
                assert value[3].upper() == "X"
            elif span["entity_type"] == "IN_MOBILE":
                assert digits[-10] == "5"


def test_enabling_redaction_with_floors_is_refused_on_measured_recall() -> None:
    taxonomy = load_taxonomy(PACK / "taxonomy.yaml")
    policy = load_policy(PACK / "policy.yaml")
    rule = policy.rules["notes_regex"].model_copy(
        update={"levels": [TransformLevel(action="redact_free_text", config={"threshold": 0.4})]}
    )
    policy = policy.model_copy(
        update={
            "rules": {**policy.rules, "notes_regex": rule},
            "validation": policy.validation.model_copy(update={"min_redaction_recall": 0.85}),
        }
    )
    with pytest.raises(PolicyError, match="min_redaction_recall"):
        validate_policy_against_taxonomy(
            taxonomy,
            policy,
            recognizer_set_hash_value=recognizer_set_hash(
                load_recognizers(PACK / "recognizers.yaml")
            ),
            redaction_benchmarks=load_redaction_benchmarks(FIXTURES / "redaction_benchmarks.json"),
        )
