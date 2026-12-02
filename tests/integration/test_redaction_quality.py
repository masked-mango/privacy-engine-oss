"""The REDACTION-QUALITY scan (pre-gate) -- PHASE_4_PLAN.md section 7,
decision 3. Distinct from tests/integration/test_leakage.py's RELEASE
GUARANTEE scan (post-write) in every way decision 3 requires them to be
distinct:

This file (redaction-quality):
  - Runs over: the post-transform frame directly.
  - Covers: every pack's recognizer configuration, INCLUDING healthcare
    (which has none this phase -- see below for why it's still listed).
  - Asserts: the redactor removed what it DETECTED in the labelled
    corpus.
  - Gated on: nothing -- never consults a gate decision.

test_leakage.py (release guarantee):
  - Runs over: the written artefact + manifest + logs.
  - Covers: approving packs only.
  - Asserts: nothing planted reached anything that left the engine.
  - Gated on: only meaningful for a pack that actually released data.

**"Removed what it detected," not "detected everything planted."** A
<100% recall model is expected (Step 5's sweep measured ~0.87-0.95
overall, and a real ~0.33 dip on PHONE_NUMBER at threshold 0.5) and is
governed separately by policy/validator.py's min_redaction_recall
startup check against the committed benchmark artifact -- NOT by this
scan. Asserting "every planted entity is gone" here would be a test that
can never pass against a real NER model, and would misrepresent what
"redaction quality" means: this scan verifies the ANONYMIZATION step
correctly removes whatever the ANALYSIS step actually found (a
mechanical correctness property -- span replaced, not silently retained,
no off-by-one leaving a trailing/leading character exposed), which is a
legitimate zero-tolerance claim independent of recall.

**A clean run here is not a release assurance.** No pack's policy.yaml
routes anything to redact_free_text yet (Step 9 wires that) -- this scan
runs directly against transforms/redact.py + tests/fixtures/
redaction_corpus.json using each pack's recognizers.yaml (or none, for
healthcare, which has neither a recognizers.yaml nor a free-text column
this phase and is included here specifically to make that point: this
scan's scope is set by "does a recognizer configuration exist to test,"
never by "would this pack's gate approve").
"""

from __future__ import annotations

import json
from pathlib import Path

from presidio_anonymizer import AnonymizerEngine

from privacy_engine.transforms.recognizers import load_recognizers
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    _build_analyzer,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_corpus.json"
DOMAINS_ROOT = REPO_ROOT / "domains"

_SCAN_THRESHOLD = 0.4
"""Matches scripts/sweep_redaction_thresholds.py's finding for this
corpus: 0.4 dominates the previously-assumed 0.5 on both recall (0.953
vs. 0.873) and precision (0.663 vs. 0.642) -- see
tests/fixtures/redaction_benchmarks.json."""

_MIN_CHECKED_SPAN_LENGTH = 4
"""Mirrors test_leakage.py's _MIN_CHECKED_VALUE_LENGTH -- a detected span
under 4 characters can trivially reappear as a substring of the
<PLACEHOLDER> token or surrounding text by pure chance, which is a
false-positive generator, not a real leakage signal."""

# Every pack this phase could plausibly configure a redactor for --
# healthcare included on purpose (see module docstring): it has no
# recognizers.yaml, so it exercises NER alone, same as any pack before
# Step 4 added recognizers.yaml at all.
_PACKS = ["insurance", "hr", "healthcare", "india_customer"]


def _load_corpus() -> list[dict[str, object]]:
    documents: list[dict[str, object]] = json.loads(CORPUS_PATH.read_text())
    return documents


def test_redaction_quality_scan_removes_every_detected_span_from_the_output() -> None:
    documents = _load_corpus()
    anonymizer = AnonymizerEngine()
    failures: list[str] = []

    for pack in _PACKS:
        pack_recognizers = load_recognizers(DOMAINS_ROOT / pack / "recognizers.yaml")
        recognizers = pack_recognizers.to_pattern_recognizers() if pack_recognizers else []
        analyzer = _build_analyzer(
            model_name=DEFAULT_MODEL_NAME,
            model_version=DEFAULT_MODEL_VERSION,
            recognizers=recognizers,
        )

        for doc in documents:
            text = doc["text"]
            assert isinstance(text, str)
            results = analyzer.analyze(
                text=text, language="en", entities=None, score_threshold=_SCAN_THRESHOLD
            )
            if not results:
                continue
            anonymized = anonymizer.anonymize(text=text, analyzer_results=results)
            redacted_text = anonymized.text

            for result in results:
                raw_substring = text[result.start : result.end]
                if len(raw_substring) < _MIN_CHECKED_SPAN_LENGTH:
                    continue
                if raw_substring in redacted_text:
                    failures.append(
                        f"pack={pack} doc={doc['id']!r}: detected span "
                        f"{raw_substring!r} ({result.entity_type}) still present "
                        "in the anonymized output"
                    )

    assert not failures, "redaction did not remove (all of) what it detected:\n" + "\n".join(
        failures
    )


def test_scan_actually_exercised_at_least_one_detection_per_pack() -> None:
    """Sanity check: if a pack's recognizer configuration produced zero
    detections across the whole corpus, the scan above would trivially
    pass having tested nothing for that pack -- this would fail silently
    without this guard."""
    documents = _load_corpus()

    for pack in _PACKS:
        pack_recognizers = load_recognizers(DOMAINS_ROOT / pack / "recognizers.yaml")
        recognizers = pack_recognizers.to_pattern_recognizers() if pack_recognizers else []
        analyzer = _build_analyzer(
            model_name=DEFAULT_MODEL_NAME,
            model_version=DEFAULT_MODEL_VERSION,
            recognizers=recognizers,
        )

        detection_count = 0
        for doc in documents:
            text = doc["text"]
            assert isinstance(text, str)
            results = analyzer.analyze(
                text=text, language="en", entities=None, score_threshold=_SCAN_THRESHOLD
            )
            detection_count += len(results)

        assert detection_count > 0, f"pack={pack}: zero detections across the whole corpus"
