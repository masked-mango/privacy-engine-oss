"""Validates tests/fixtures/redaction_corpus.json -- the labelled
free-text corpus scripts/generate_redaction_corpus.py produces
(PHASE_4_PLAN.md section 6.1). Tests the committed OUTPUT ARTIFACT,
matching this project's existing convention for generator scripts
(scripts/generate_golden_dataset.py has no dedicated test file either;
tests/golden/* validates its output instead) -- not the generator's
internal functions, which are not imported here.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_corpus.json"

_KNOWN_ENTITY_TYPES = {"PERSON", "LOCATION", "ORGANIZATION", "PHONE_NUMBER", "EMAIL_ADDRESS"}
"""Presidio's own output vocabulary for the entity types this corpus
plants -- verified empirically against a real AnalyzerEngine call using
the pinned en_core_web_sm model (see the generator script's docstring),
not assumed from spaCy's raw NER labels."""


def _load_corpus() -> list[dict[str, object]]:
    return json.loads(CORPUS_PATH.read_text())


def test_corpus_file_exists_and_is_non_empty() -> None:
    documents = _load_corpus()
    assert documents, "the corpus must contain at least one document"


def test_every_span_offset_extracts_non_empty_text() -> None:
    documents = _load_corpus()
    for doc in documents:
        text = doc["text"]
        for span in doc["spans"]:
            extracted = text[span["start"] : span["end"]]
            assert extracted, f"empty span in document {doc['id']!r}: {span}"
            assert extracted.strip() == extracted, (
                f"span in document {doc['id']!r} has leading/trailing whitespace: {span!r} "
                f"-> {extracted!r}"
            )


def test_only_known_entity_types_are_used() -> None:
    documents = _load_corpus()
    used_types = {span["entity_type"] for doc in documents for span in doc["spans"]}
    assert used_types <= _KNOWN_ENTITY_TYPES, f"unexpected entity types: {used_types}"


def test_spans_within_a_document_never_overlap() -> None:
    documents = _load_corpus()
    for doc in documents:
        spans = sorted(doc["spans"], key=lambda s: s["start"])
        for a, b in zip(spans, spans[1:], strict=False):
            assert (
                a["end"] <= b["start"]
            ), f"overlapping spans in document {doc['id']!r}: {a} and {b}"


def test_no_entities_template_documents_have_zero_spans() -> None:
    documents = _load_corpus()
    no_entity_docs = [d for d in documents if d["template_id"] == "no_entities"]
    assert no_entity_docs, "sanity check: the no_entities template must be represented"
    for doc in no_entity_docs:
        assert doc["spans"] == []


def test_every_document_has_a_unique_id() -> None:
    documents = _load_corpus()
    ids = [d["id"] for d in documents]
    assert len(ids) == len(set(ids))


def test_generator_is_deterministic(tmp_path: Path) -> None:
    """Re-running the generator against a fresh output path must produce
    byte-identical content to the committed file (CLAUDE.md section 4:
    no unseeded randomness) -- run as a subprocess, not an import, since
    scripts/ is not a package this project's tests otherwise import from."""
    script = REPO_ROOT / "scripts" / "generate_redaction_corpus.py"
    env_override = f"""
import sys
sys.path.insert(0, {str(script.parent)!r})
import generate_redaction_corpus as m
import random
docs = m.generate_corpus(random.Random(m.CORPUS_SEED))
import json
print(json.dumps(docs, indent=2, sort_keys=False))
"""
    result = subprocess.run(
        [sys.executable, "-c", env_override],
        capture_output=True,
        text=True,
        check=True,
        cwd=REPO_ROOT,
    )
    regenerated = json.loads(result.stdout)
    committed = _load_corpus()
    assert regenerated == committed
