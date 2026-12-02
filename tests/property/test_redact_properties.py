"""Property-based invariants for redact_free_text (CLAUDE.md section 11) --
not just the fixed-example tests in tests/unit/test_redact.py.

The analyzer/anonymizer are built ONCE at module scope, not inside each
`@given`-decorated function: real NER inference is orders of magnitude
slower than pseudonymise's HMAC (docs/adr/0023's measured ~950-1000
us/doc), so max_examples is kept small and deadline disabled -- this
suite verifies genuine invariants over a sample of arbitrary text, it
does not attempt pseudonymise_properties.py's full 100-example default.
"""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from presidio_anonymizer import AnonymizerEngine

from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    _build_analyzer,
    _redact_batch,
    redact_document,
)

_analyzer = _build_analyzer(
    model_name=DEFAULT_MODEL_NAME, model_version=DEFAULT_MODEL_VERSION, recognizers=[]
)
_anonymizer = AnonymizerEngine()

_SLOW_SETTINGS = settings(
    max_examples=15, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)


@_SLOW_SETTINGS
@given(text=st.text(min_size=1, max_size=200))
def test_redact_document_is_deterministic_for_arbitrary_text(text: str) -> None:
    first = redact_document(
        text, analyzer=_analyzer, anonymizer=_anonymizer, threshold=0.4, entities=None
    )
    second = redact_document(
        text, analyzer=_analyzer, anonymizer=_anonymizer, threshold=0.4, entities=None
    )
    assert first == second


@_SLOW_SETTINGS
@given(text=st.text(alphabet=" \t\n", min_size=0, max_size=10))
def test_whitespace_only_and_empty_text_pass_through_unchanged(text: str) -> None:
    """Mirrors _redact_batch's documented contract (tests/unit/test_redact.py's
    fixed-example version) over a sample of arbitrary whitespace
    combinations, not just one hand-picked string."""
    redacted, reasons = _redact_batch(
        [text],
        analyzer=_analyzer,
        anonymizer=_anonymizer,
        threshold=0.4,
        entities=None,
        batch_size=8,
    )
    assert redacted == [text]
    assert reasons == [None]


@_SLOW_SETTINGS
@given(text=st.text(min_size=1, max_size=200))
def test_redact_batch_never_lengthens_a_document_with_no_detections(text: str) -> None:
    """A document redact_document finds nothing in must come back byte-for-
    byte unchanged -- anonymize() only ever replaces detected spans, so
    zero detections means zero replacements, never an incidental mutation
    (e.g. whitespace normalisation) introduced by the round trip through
    Presidio."""
    results = _analyzer.analyze(text=text, language="en", entities=None, score_threshold=0.4)
    if results:
        return  # only asserting the no-detections case here
    redacted, _ = _redact_batch(
        [text],
        analyzer=_analyzer,
        anonymizer=_anonymizer,
        threshold=0.4,
        entities=None,
        batch_size=8,
    )
    assert redacted == [text]
