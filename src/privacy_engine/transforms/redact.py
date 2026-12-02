"""Free-text redaction via Presidio + spaCy NER (PHASE_4_PLAN.md).

RedactFreeTextTransform is a Transform-protocol adapter, not a
Classifier -- see docs/adr/0021 for why: Field is schema-only ("never
holds a cell value") and Classification's own docstring forbids reuse
for value-level classification. NER needs the actual cell text, which
only a Transform sees.

The second (and, per CLAUDE.md section 5 as amended by docs/adr/0023,
last-documented) row-wise exception alongside pseudonymise. Presidio's
batch analysis genuinely needs a whole column's values at once
(spaCy's nlp.pipe()-style batching happens inside BatchAnalyzerEngine),
which pl.Expr.map_batches() provides while staying inside the lazy
expression graph -- the frame is never collected early just to redact
one column.
"""

from __future__ import annotations

import importlib.util
import json
from functools import cache
from pathlib import Path

import polars as pl
from presidio_analyzer import AnalyzerEngine, BatchAnalyzerEngine, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngine, NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from pydantic import BaseModel, ConfigDict, ValidationError

from privacy_engine.core.errors import PolicyError, RedactionEngineError
from privacy_engine.core.models import Classification
from privacy_engine.transforms._quarantine import quarantine_column_name

DEFAULT_MODEL_NAME = "en_core_web_sm"
DEFAULT_MODEL_VERSION = "3.8.0"
DEFAULT_BATCH_SIZE = 32
"""Measured, not guessed (docs/adr/0023): sweeping batch_size against the
600-row golden insurance adjuster_notes column showed diminishing returns
past 32 (~923us/doc at 32 vs. ~864us/doc at 128, against ~1192us/doc at
the previous default of 8) -- 32 captures most of the available gain
without assuming a pack's free-text column is large enough to benefit
from a bigger batch. Still overridable per pack via config['batch_size']."""

_RESULT_STRUCT_DTYPE = pl.Struct({"value": pl.Utf8, "reason": pl.Utf8})


class RedactionMetrics(BaseModel):
    """recall/precision are None, not 0.0, when the corpus had nothing to
    measure them against (PHASE_4_PLAN.md section 6.2's sweep script
    never reports a misleading 0/0 "0.0") -- policy/validator.py's
    min_redaction_recall check treats a None recall as unmet by any
    declared floor, never as a passing score."""

    model_config = ConfigDict(frozen=True)

    recall: float | None = None
    precision: float | None = None


class RedactionBenchmarkEntry(BaseModel):
    """One row of tests/fixtures/redaction_benchmarks.json -- the
    committed release artifact PHASE_4_PLAN.md section 0.1 requires:
    recall cannot be measured at runtime (no ground truth in production),
    so the engine consults this pre-computed lookup at startup instead.
    Keyed by (model_name, model_version, threshold, recognizer_set_hash)
    -- see transforms/recognizers.py's recognizer_set_hash()."""

    model_config = ConfigDict(frozen=True)

    pack: str
    model_name: str
    model_version: str
    threshold: float
    recognizer_set_hash: str
    overall: RedactionMetrics
    per_entity: dict[str, RedactionMetrics]


def load_redaction_benchmarks(path: Path) -> list[RedactionBenchmarkEntry]:
    """Returns [] if `path` doesn't exist -- a pack that never routes any
    rule to redact_free_text has no reason for the artifact to exist, and
    an empty list makes policy/validator.py's benchmark lookup correctly
    fail closed (no entry found) for any pack that DOES use
    redact_free_text without one, rather than needing a separate
    file-missing code path. A file that exists but is malformed or
    schema-invalid still raises PolicyError."""
    if not path.exists():
        return []

    try:
        raw = path.read_text()
    except OSError as exc:
        raise PolicyError(reason=f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyError(reason=f"malformed JSON: {exc}", path=str(path)) from exc

    if not isinstance(loaded, list):
        raise PolicyError(
            reason="redaction benchmarks file must contain a JSON list", path=str(path)
        )

    try:
        return [RedactionBenchmarkEntry.model_validate(entry) for entry in loaded]
    except ValidationError as exc:
        raise PolicyError(reason=str(exc), path=str(path)) from exc


class TextEntityCount(BaseModel):
    """Per-column, per-entity-type COUNTS only -- never spans, never
    matched text, never an offset (PHASE_4_PLAN.md section 2.1: an
    offset plus the source document reconstructs the value exactly; an
    offset alone still leaks position and length -- counts by type
    answer every legitimate audit question without carrying a pointer).
    Exists for structured logging ("14 PERSON entities redacted from
    column X"); never written to a manifest, never returned outside
    this module."""

    model_config = ConfigDict(frozen=True)

    entity_type: str
    count: int
    min_score: float
    max_score: float


@cache
def _load_nlp_engine(model_name: str, model_version: str) -> NlpEngine:
    """Cached per (model_name, model_version) -- loading the spaCy
    pipeline is the expensive part and this module never reloads it
    twice for the same configuration within one process.

    **Verifies the model is already installed BEFORE calling anything
    from spaCy/Presidio that could attempt a download.** spaCy's model
    loading path can fall through to `spacy.cli.download` for an
    unrecognised package name, which calls `sys.exit()` on failure --
    not a catchable exception, and not something this engine may ever
    trigger implicitly. `importlib.util.find_spec` only inspects
    already-installed packages; it cannot itself install anything.
    Discovered the hard way during Phase 4 Step 2's exploration: a bare
    `AnalyzerEngine()` with no explicit nlp_engine silently downloaded
    Presidio's own default model (en_core_web_lg, ~400MB) -- this
    module never constructs an AnalyzerEngine without an explicit,
    pre-verified NlpEngineProvider configuration.
    """
    if importlib.util.find_spec(model_name) is None:
        raise RedactionEngineError(
            f"spaCy model {model_name!r} is not installed -- it must be a pinned "
            "project dependency (pyproject.toml), never downloaded at run time"
        )

    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": model_name}],
    }
    try:
        provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
        nlp_engine = provider.create_engine()
    except Exception as exc:
        raise RedactionEngineError(f"could not load spaCy model {model_name!r}: {exc}") from exc

    loaded_version = nlp_engine.nlp["en"].meta.get("version")
    if loaded_version != model_version:
        raise RedactionEngineError(
            f"spaCy model {model_name!r} version mismatch: pinned {model_version!r}, "
            f"but the installed package reports {loaded_version!r} -- pyproject.toml's "
            "pin and the installed package have drifted apart"
        )
    return nlp_engine


def _build_analyzer(
    *, model_name: str, model_version: str, recognizers: list[PatternRecognizer]
) -> AnalyzerEngine:
    """A fresh AnalyzerEngine per call, built from the CACHED (expensive)
    nlp_engine -- constructing AnalyzerEngine itself is cheap once the
    model is already loaded. Deliberately not itself cached: mutating a
    shared, cached AnalyzerEngine's recognizer registry (to add pack-
    specific recognizers.yaml entries, Step 4) would leak one pack's
    recognizers into every other pack's redaction within the same
    process -- a real cross-contamination bug, not a performance nicety
    being left on the table."""
    try:
        nlp_engine = _load_nlp_engine(model_name, model_version)
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    except RedactionEngineError:
        raise
    except Exception as exc:
        raise RedactionEngineError(f"could not build analyzer engine: {exc}") from exc

    for recognizer in recognizers:
        analyzer.registry.add_recognizer(recognizer)
    return analyzer


def redact_document(
    text: str,
    *,
    analyzer: AnalyzerEngine,
    anonymizer: AnonymizerEngine,
    threshold: float,
    entities: list[str] | None,
) -> str:
    """Scalar reference oracle -- one document, not batched. Defines the
    semantics _redact_batch's real (BatchAnalyzerEngine-based) production
    path must match exactly; used directly by tests, not by apply()."""
    results = analyzer.analyze(
        text=text, language="en", entities=entities, score_threshold=threshold
    )
    anonymize_result = anonymizer.anonymize(text=text, analyzer_results=results)
    return str(anonymize_result.text)


def _redact_batch(
    texts: list[str | None],
    *,
    analyzer: AnalyzerEngine,
    anonymizer: AnonymizerEngine,
    threshold: float,
    entities: list[str] | None,
    batch_size: int,
) -> tuple[list[str | None], list[str | None]]:
    """Returns (redacted_values, quarantine_reasons), same length and
    order as `texts`.

    Null / empty / whitespace-only inputs are never analysed
    (PHASE_4_PLAN.md section 2.2) -- excluded from the batch sent to
    Presidio entirely, not merely skipped in the output, and returned
    unchanged (not coerced to None if the input was a non-null empty
    string).
    """
    non_empty: list[tuple[int, str]] = [
        (i, t) for i, t in enumerate(texts) if t is not None and t.strip() != ""
    ]
    to_analyze_indices = [i for i, _ in non_empty]
    to_analyze_texts: list[str] = [t for _, t in non_empty]

    redacted: list[str | None] = list(texts)
    reasons: list[str | None] = [None] * len(texts)

    if not to_analyze_texts:
        return redacted, reasons

    batch_analyzer = BatchAnalyzerEngine(analyzer_engine=analyzer)
    try:
        batch_results = list(
            batch_analyzer.analyze_iterator(
                to_analyze_texts,
                language="en",
                entities=entities,
                score_threshold=threshold,
                batch_size=batch_size,
            )
        )
    except Exception as exc:
        # No per-document isolation at the batch-analysis level -- a
        # failure here means the engine itself is broken for this
        # column, not that one document was malformed. Systemic.
        raise RedactionEngineError(f"batch analysis failed: {exc}") from exc

    for idx, text, results in zip(to_analyze_indices, to_analyze_texts, batch_results, strict=True):
        try:
            anonymize_result = anonymizer.anonymize(text=text, analyzer_results=results)
            redacted[idx] = str(anonymize_result.text)
        except Exception:
            redacted[idx] = None
            reasons[idx] = "redaction_failed"

    return redacted, reasons


class RedactFreeTextTransform:
    """config: {'threshold': float (required -- domain-pack-owned, no
    silent default: PHASE_4_PLAN.md section 6.2), 'entities': list[str]
    | None (optional, None = every entity type the analyzer supports),
    'model_name'/'model_version': str (optional, default the pinned
    en_core_web_sm/3.8.0), 'batch_size': int (optional), 'recognizers':
    list[PatternRecognizer] (optional, injected by the orchestrator from
    a loaded domains/<pack>/recognizers.yaml -- Step 4)."""

    @property
    def name(self) -> str:
        return "redact_free_text"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        threshold_raw = config["threshold"]
        if not isinstance(threshold_raw, int | float):
            raise TypeError(
                f"redact_free_text config['threshold'] must be a number, "
                f"got {type(threshold_raw)!r}"
            )
        threshold = float(threshold_raw)

        entities = config.get("entities")
        if entities is not None and not isinstance(entities, list):
            raise TypeError("redact_free_text config['entities'] must be a list or None")

        model_name_raw = config.get("model_name", DEFAULT_MODEL_NAME)
        if not isinstance(model_name_raw, str):
            raise TypeError("redact_free_text config['model_name'] must be a str")
        model_version_raw = config.get("model_version", DEFAULT_MODEL_VERSION)
        if not isinstance(model_version_raw, str):
            raise TypeError("redact_free_text config['model_version'] must be a str")

        batch_size_raw = config.get("batch_size", DEFAULT_BATCH_SIZE)
        if not isinstance(batch_size_raw, int):
            raise TypeError("redact_free_text config['batch_size'] must be an int")

        recognizers_raw = config.get("recognizers", [])
        if not isinstance(recognizers_raw, list):
            raise TypeError("redact_free_text config['recognizers'] must be a list")
        recognizers: list[PatternRecognizer] = recognizers_raw

        analyzer = _build_analyzer(
            model_name=model_name_raw, model_version=model_version_raw, recognizers=recognizers
        )
        anonymizer = AnonymizerEngine()

        def _batch_callback(series: pl.Series) -> pl.Series:
            values, reasons = _redact_batch(
                series.to_list(),
                analyzer=analyzer,
                anonymizer=anonymizer,
                threshold=threshold,
                entities=entities,
                batch_size=batch_size_raw,
            )
            return pl.Series(
                [{"value": v, "reason": r} for v, r in zip(values, reasons, strict=True)],
                dtype=_RESULT_STRUCT_DTYPE,
            )

        exprs: list[pl.Expr] = []
        for c in classifications:
            struct_col = f"__redact_struct__{c.field_name}"
            exprs.append(
                pl.col(c.field_name)
                .map_batches(_batch_callback, return_dtype=_RESULT_STRUCT_DTYPE)
                .alias(struct_col)
            )
        data = data.with_columns(exprs)

        unpack_exprs: list[pl.Expr] = []
        for c in classifications:
            struct_col = f"__redact_struct__{c.field_name}"
            unpack_exprs.append(pl.col(struct_col).struct.field("value").alias(c.field_name))
            unpack_exprs.append(
                pl.col(struct_col)
                .struct.field("reason")
                .alias(quarantine_column_name(c.field_name))
            )
        data = data.with_columns(unpack_exprs)
        return data.drop([f"__redact_struct__{c.field_name}" for c in classifications])
