"""How many planted values in the India corpus are fully removed, whatever
label caught them (docs/adr/0049). "Fully removed" means every letter and
digit of the value falls inside a detected span.

Run standalone: `python scripts/report_india_redaction.py`
"""

from __future__ import annotations

from sweep_redaction_thresholds import (
    INDIA_CORPUS_PATH,
    REPO_ROOT,
    _detections_at_threshold,
    _load_corpus,
)

from privacy_engine.transforms.recognizers import load_recognizers
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    _build_analyzer,
)

THRESHOLD = 0.4


def main() -> None:
    config = load_recognizers(REPO_ROOT / "domains/india_customer/recognizers.yaml")
    assert config is not None
    analyzer = _build_analyzer(
        model_name=DEFAULT_MODEL_NAME,
        model_version=DEFAULT_MODEL_VERSION,
        recognizers=config.to_pattern_recognizers(),
    )
    documents = _load_corpus(INDIA_CORPUS_PATH)
    detections = _detections_at_threshold(documents, analyzer, THRESHOLD)

    removed: dict[str, int] = {}
    total: dict[str, int] = {}
    for doc in documents:
        covered = {i for _, start, end in detections[doc["id"]] for i in range(start, end)}
        for span in doc["spans"]:
            kind = span["entity_type"]
            total[kind] = total.get(kind, 0) + 1
            gone = all(
                i in covered or not doc["text"][i].isalnum()
                for i in range(span["start"], span["end"])
            )
            removed[kind] = removed.get(kind, 0) + gone

    for kind in sorted(total):
        print(f"{kind:14} fully removed {removed[kind]} of {total[kind]}")


if __name__ == "__main__":
    main()
