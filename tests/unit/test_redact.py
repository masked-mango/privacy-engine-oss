"""transforms/redact.py -- happy path, null/empty/whitespace passthrough,
value-level quarantine on a per-document failure, systemic
RedactionEngineError on a bad/uninstalled model or a version mismatch,
and determinism (PHASE_4_PLAN.md section 3: same column redacted twice,
in a fresh process, and across two batch sizes must be byte-identical).

Uses the real, pinned en_core_web_sm model throughout -- no mocking of
Presidio/spaCy -- matching this project's convention of testing against
real library behaviour rather than assumed behaviour (see this module's
own docstring and scripts/generate_redaction_corpus.py's docstring for
why: several of this phase's real bugs were only caught by running the
actual model).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import polars as pl
import pytest
from presidio_anonymizer import AnonymizerEngine

from privacy_engine.core.errors import RedactionEngineError
from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.transforms.redact import (
    RedactFreeTextTransform,
    _build_analyzer,
    redact_document,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _classification(field_name: str) -> Classification:
    return Classification(
        field_name=field_name,
        categories=[Category.SENSITIVE_ATTRIBUTE],
        matched_rules=["some_rule"],
        matched_patterns=["some_pattern"],
        domain_pack="test",
        confidence=1.0,
    )


def test_name_property() -> None:
    assert RedactFreeTextTransform().name == "redact_free_text"


def test_apply_redacts_detected_entities() -> None:
    frame = pl.DataFrame(
        {"notes": ["Sarah Chen called to report a delayed claim on behalf of Acme Logistics."]}
    ).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    text = result["notes"][0]
    assert "Sarah Chen" not in text
    assert "Acme Logistics" not in text
    assert "<PERSON>" in text
    assert "<ORGANIZATION>" in text


def test_apply_leaves_documents_with_no_entities_unchanged() -> None:
    # Verified empirically to produce zero Presidio matches at threshold
    # 0.5 -- unlike the corpus's own "no_entities" template sentence
    # ("...five-day window."), which DATE_TIME picks up on "five-day"
    # (a real, safe-direction false positive: over-redaction, not
    # under-redaction -- noted for the Step 5/6 benchmark work, not a bug
    # in this transform).
    text = "The invoice total was recalculated after the discount was applied."
    frame = pl.DataFrame({"notes": [text]}).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    assert result["notes"][0] == text


def test_apply_passes_through_null_empty_and_whitespace_unchanged() -> None:
    frame = pl.DataFrame({"notes": [None, "", "   "]}).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    assert result["notes"].to_list() == [None, "", "   "]
    # never analysed -- no quarantine reason recorded for any of them
    reason_col = quarantine_column_name("notes")
    assert result[reason_col].to_list() == [None, None, None]


def test_apply_only_touches_classified_columns() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."], "untouched": ["still here"]}).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    assert result["untouched"][0] == "still here"


def test_apply_emits_quarantine_sidecar_column() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    assert quarantine_column_name("notes") in result.columns
    assert result[quarantine_column_name("notes")][0] is None


def test_apply_records_quarantine_reason_on_per_document_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A single document that fails during anonymize() is quarantined
    (value-level), not allowed to abort the whole run -- PHASE_4_PLAN.md
    section 2.2's per-document failure isolation inside the batch."""

    def _boom(self: AnonymizerEngine, *, text: str, analyzer_results: object) -> object:
        raise RuntimeError("simulated anonymize failure")

    monkeypatch.setattr(AnonymizerEngine, "anonymize", _boom)

    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()

    assert result["notes"][0] is None
    assert result[quarantine_column_name("notes")][0] == "redaction_failed"


def test_apply_raises_systemic_error_for_uninstalled_model() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(RedactionEngineError, match="not installed"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "model_name": "not_a_real_model"},
        ).collect()


def test_apply_raises_systemic_error_on_version_mismatch() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(RedactionEngineError, match="version mismatch"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "model_version": "9.9.9"},
        ).collect()


def test_apply_rejects_missing_threshold() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(KeyError):
        transform.apply(frame, classifications=[_classification("notes")], config={}).collect()


def test_apply_rejects_non_numeric_threshold() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="threshold"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": "high"},
        ).collect()


def test_apply_rejects_non_list_entities() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="entities"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "entities": "PERSON"},
        ).collect()


def test_apply_rejects_non_str_model_name() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="model_name"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "model_name": 123},
        ).collect()


def test_apply_rejects_non_str_model_version() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="model_version"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "model_version": 3.8},
        ).collect()


def test_apply_rejects_non_int_batch_size() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="batch_size"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "batch_size": "8"},
        ).collect()


def test_apply_rejects_non_list_recognizers() -> None:
    frame = pl.DataFrame({"notes": ["Sarah Chen called."]}).lazy()
    transform = RedactFreeTextTransform()

    with pytest.raises(TypeError, match="recognizers"):
        transform.apply(
            frame,
            classifications=[_classification("notes")],
            config={"threshold": 0.5, "recognizers": "not-a-list"},
        ).collect()


def test_redact_document_matches_apply_for_a_single_row() -> None:
    """The scalar reference oracle and the batch production path must
    agree exactly -- redact_document defines the semantics _redact_batch
    is built to match."""
    text = "Sarah Chen called to report a delayed claim on behalf of Acme Logistics."
    analyzer = _build_analyzer(model_name="en_core_web_sm", model_version="3.8.0", recognizers=[])
    anonymizer = AnonymizerEngine()

    oracle_result = redact_document(
        text, analyzer=analyzer, anonymizer=anonymizer, threshold=0.5, entities=None
    )

    frame = pl.DataFrame({"notes": [text]}).lazy()
    transform = RedactFreeTextTransform()
    batch_result = transform.apply(
        frame, classifications=[_classification("notes")], config={"threshold": 0.5}
    ).collect()["notes"][0]

    assert oracle_result == batch_result


# --- Determinism (PHASE_4_PLAN.md section 3) --------------------------------

_DETERMINISM_TEXTS = [
    "Sarah Chen called to report a delayed claim on behalf of Acme Logistics.",
    "James O'Brien from Meridian Health confirmed the address in Bristol. "
    "Reach them at 020 7946 0958 or j.obrien@example.com.",
    None,
    "",
    "The claim was processed within the standard five-day window.",
]


def _run_redaction(batch_size: int) -> list[str | None]:
    frame = pl.DataFrame({"notes": _DETERMINISM_TEXTS}).lazy()
    transform = RedactFreeTextTransform()
    result = transform.apply(
        frame,
        classifications=[_classification("notes")],
        config={"threshold": 0.5, "batch_size": batch_size},
    ).collect()
    values: list[str | None] = result["notes"].to_list()
    return values


def test_redaction_is_deterministic_within_a_process() -> None:
    first = _run_redaction(batch_size=8)
    second = _run_redaction(batch_size=8)
    assert first == second


def test_redaction_is_deterministic_across_batch_sizes() -> None:
    small_batches = _run_redaction(batch_size=1)
    large_batches = _run_redaction(batch_size=8)
    assert small_batches == large_batches


def test_redaction_is_deterministic_across_a_fresh_process() -> None:
    script = f"""
import sys
sys.path.insert(0, {str(REPO_ROOT / "src")!r})
import polars as pl
from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms.redact import RedactFreeTextTransform

texts = {_DETERMINISM_TEXTS!r}

def cls(name):
    return Classification(
        field_name=name,
        categories=[Category.SENSITIVE_ATTRIBUTE],
        matched_rules=["r"],
        matched_patterns=["p"],
        domain_pack="test",
        confidence=1.0,
    )

frame = pl.DataFrame({{"notes": texts}}).lazy()
transform = RedactFreeTextTransform()
result = transform.apply(
    frame, classifications=[cls("notes")], config={{"threshold": 0.5}}
).collect()
import json
print(json.dumps(result["notes"].to_list()))
"""
    proc_result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
        cwd=REPO_ROOT,
    )
    fresh_process_output = json.loads(proc_result.stdout)
    in_process_output = _run_redaction(batch_size=8)
    assert fresh_process_output == in_process_output
