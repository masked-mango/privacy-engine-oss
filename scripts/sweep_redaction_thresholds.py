"""Sweeps Presidio's confidence threshold against the labelled redaction
corpus and writes tests/fixtures/redaction_benchmarks.json
(PHASE_4_PLAN.md section 6.2) -- the committed release artifact
policy/validator.py's startup check (section 0.1) consults so that
'someone bumped the spaCy model and shipped' becomes a startup failure,
not a silent accuracy regression.

**Regenerable, never hand-transcribed** -- the standard TRANSFORM_
COVERAGE.md already sets. Also prints a markdown table (for ADR 0022)
to stdout.

**Partial-overlap convention (section 6.1), stated because the two
choices give materially different numbers:**
- Recall (the privacy number: a missed entity is leaked PII) uses
  ANY-OVERLAP matching -- a detected span catching "John" out of "John
  Smith" still counts as having found that entity, because the PII was
  still leaked from a redaction-quality standpoint.
- Precision (the utility number: over-redaction destroys granted
  analytical value) uses EXACT-BOUNDARY matching -- the same partial
  "John" hit is NOT a clean precision hit, because the surrounding
  "Smith" was left exposed while the redaction placeholder still cost
  utility.

These are two independently-computed matching passes over the same
detections, not one pass reused for both metrics.

An entity type with zero ground-truth spans in the corpus has no
measurable recall and is omitted from that type's per_entity entry
(never reported as a misleading 0/0 "0.0"); likewise a type with zero
detections has no measurable precision. This matters today specifically
for the domain-identifier types (POLICY_NUMBER, CLAIM_ID, EMPLOYEE_ID):
the corpus does not yet plant any inside a document's text (that lands
in PHASE_4_PLAN.md's Step 9 -- corpus enrichment), so this sweep can
score whether a pack's recognizers.yaml produces any FALSE positives on
NER-only text, but not their recall until Step 9's enrichment lands and
this script is re-run.

Run standalone: `python scripts/sweep_redaction_thresholds.py`
Writes: tests/fixtures/redaction_benchmarks.json
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import TypedDict

from presidio_analyzer import AnalyzerEngine, BatchAnalyzerEngine

from privacy_engine.transforms.recognizers import load_recognizers, recognizer_set_hash
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    _build_analyzer,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_corpus.json"
OUTPUT_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_benchmarks.json"

THRESHOLD_SWEEP = [0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]

INDIA_CORPUS_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_corpus_india.json"

# (pack name, path to its recognizers.yaml, labelled corpus). Healthcare is deliberately
# absent: it blocks at the gate regardless (PHASE_4_PLAN.md section 0.3),
# so it never routes any rule to redact_free_text and needs no benchmark
# entry.
_PACKS_TO_BENCHMARK = [
    ("insurance", REPO_ROOT / "domains" / "insurance" / "recognizers.yaml", CORPUS_PATH),
    ("hr", REPO_ROOT / "domains" / "hr" / "recognizers.yaml", CORPUS_PATH),
    # Benchmarked so the numbers are on record; the pack does not enable redaction.
    ("india_customer", REPO_ROOT / "domains/india_customer/recognizers.yaml", INDIA_CORPUS_PATH),
]


class _Span(TypedDict):
    start: int
    end: int
    entity_type: str


class _Document(TypedDict):
    id: str
    template_id: str
    text: str
    spans: list[_Span]


def _load_corpus(path: Path) -> list[_Document]:
    documents: list[_Document] = json.loads(path.read_text())
    return documents


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def _compute_metrics(
    documents: list[_Document],
    detections_by_doc_id: dict[str, list[tuple[str, int, int]]],
) -> tuple[dict[str, float], dict[str, dict[str, float]]]:
    """Two independent matching passes, per this module's docstring:
    any-overlap for recall, exact-boundary for precision. Returns
    (overall, per_entity), each entry only present when its denominator
    is non-zero (never a misleading 0/0)."""
    recall_tp: Counter[str] = Counter()
    recall_total: Counter[str] = Counter()
    precision_tp: Counter[str] = Counter()
    precision_total: Counter[str] = Counter()

    for doc in documents:
        detections = detections_by_doc_id[doc["id"]]

        for gt in doc["spans"]:
            recall_total[gt["entity_type"]] += 1
            hit = any(
                d_type == gt["entity_type"]
                and _spans_overlap(d_start, d_end, gt["start"], gt["end"])
                for d_type, d_start, d_end in detections
            )
            if hit:
                recall_tp[gt["entity_type"]] += 1

        exact_gt = {(s["entity_type"], s["start"], s["end"]) for s in doc["spans"]}
        for d_type, d_start, d_end in detections:
            precision_total[d_type] += 1
            if (d_type, d_start, d_end) in exact_gt:
                precision_tp[d_type] += 1

    types = sorted(set(recall_total) | set(precision_total))
    per_entity: dict[str, dict[str, float]] = {}
    for entity_type in types:
        entry: dict[str, float] = {}
        if recall_total[entity_type] > 0:
            entry["recall"] = recall_tp[entity_type] / recall_total[entity_type]
        if precision_total[entity_type] > 0:
            entry["precision"] = precision_tp[entity_type] / precision_total[entity_type]
        if entry:
            per_entity[entity_type] = entry

    overall: dict[str, float] = {}
    recall_denominator = sum(recall_total.values())
    if recall_denominator > 0:
        overall["recall"] = sum(recall_tp.values()) / recall_denominator
    precision_denominator = sum(precision_total.values())
    if precision_denominator > 0:
        overall["precision"] = sum(precision_tp.values()) / precision_denominator

    return overall, per_entity


def _detections_at_threshold(
    documents: list[_Document], analyzer_engine: AnalyzerEngine, threshold: float
) -> dict[str, list[tuple[str, int, int]]]:
    batch_analyzer = BatchAnalyzerEngine(analyzer_engine=analyzer_engine)
    texts = [doc["text"] for doc in documents]
    batch_results = list(
        batch_analyzer.analyze_iterator(
            texts, language="en", entities=None, score_threshold=threshold
        )
    )
    return {
        doc["id"]: [(r.entity_type, r.start, r.end) for r in results]
        for doc, results in zip(documents, batch_results, strict=True)
    }


def sweep() -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []

    for pack_name, recognizers_path, corpus_path in _PACKS_TO_BENCHMARK:
        documents = _load_corpus(corpus_path)
        pack_recognizers = load_recognizers(recognizers_path)
        recognizers = pack_recognizers.to_pattern_recognizers() if pack_recognizers else []
        set_hash = recognizer_set_hash(pack_recognizers)

        analyzer = _build_analyzer(
            model_name=DEFAULT_MODEL_NAME,
            model_version=DEFAULT_MODEL_VERSION,
            recognizers=recognizers,
        )

        for threshold in THRESHOLD_SWEEP:
            detections = _detections_at_threshold(documents, analyzer, threshold)
            overall, per_entity = _compute_metrics(documents, detections)
            entries.append(
                {
                    "pack": pack_name,
                    "model_name": DEFAULT_MODEL_NAME,
                    "model_version": DEFAULT_MODEL_VERSION,
                    "threshold": threshold,
                    "recognizer_set_hash": set_hash,
                    "overall": overall,
                    "per_entity": per_entity,
                }
            )

    return entries


def _print_markdown_table(entries: list[dict[str, object]]) -> None:
    print("| pack | threshold | recall | precision |")
    print("|---|---|---|---|")
    for entry in entries:
        overall = entry["overall"]
        assert isinstance(overall, dict)
        recall = overall.get("recall")
        precision = overall.get("precision")
        recall_str = f"{recall:.3f}" if recall is not None else "n/a"
        precision_str = f"{precision:.3f}" if precision is not None else "n/a"
        print(f"| {entry['pack']} | {entry['threshold']} | {recall_str} | {precision_str} |")


def main() -> None:
    entries = sweep()
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(entries, indent=2, sort_keys=False) + "\n")
    print(f"wrote {OUTPUT_PATH} ({len(entries)} entries)\n")
    _print_markdown_table(entries)


if __name__ == "__main__":
    main()
