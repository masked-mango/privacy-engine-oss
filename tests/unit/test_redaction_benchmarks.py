"""Validates tests/fixtures/redaction_benchmarks.json -- the committed
release artifact scripts/sweep_redaction_thresholds.py produces
(PHASE_4_PLAN.md section 0.1/6.2). Tests the committed OUTPUT ARTIFACT,
matching this project's existing convention for generator scripts
(scripts/generate_golden_dataset.py has no dedicated test file either) --
not the sweep script's internal functions, which are not imported here.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCHMARKS_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_benchmarks.json"


def _load_benchmarks() -> list[dict[str, object]]:
    data: list[dict[str, object]] = json.loads(BENCHMARKS_PATH.read_text())
    return data


def test_benchmarks_file_exists_and_is_non_empty() -> None:
    entries = _load_benchmarks()
    assert entries, "the benchmark artifact must contain at least one entry"


def test_every_entry_has_the_lookup_key_fields() -> None:
    entries = _load_benchmarks()
    for entry in entries:
        for field in ("model_name", "model_version", "threshold", "recognizer_set_hash"):
            assert field in entry, f"entry missing {field!r}: {entry}"


def test_lookup_key_is_unique_per_entry() -> None:
    """(model_name, model_version, threshold, recognizer_set_hash) is the
    benchmark lookup key (PHASE_4_PLAN.md section 0.1) -- two entries
    sharing a key would make the startup check's lookup ambiguous."""
    entries = _load_benchmarks()
    keys = [
        (e["model_name"], e["model_version"], e["threshold"], e["recognizer_set_hash"])
        for e in entries
    ]
    assert len(keys) == len(set(keys))


def test_overall_and_per_entity_scores_are_probabilities() -> None:
    entries = _load_benchmarks()
    for entry in entries:
        overall = entry["overall"]
        assert isinstance(overall, dict)
        for metric_value in overall.values():
            assert 0.0 <= metric_value <= 1.0

        per_entity = entry["per_entity"]
        assert isinstance(per_entity, dict)
        for entity_scores in per_entity.values():
            for metric_value in entity_scores.values():
                assert 0.0 <= metric_value <= 1.0


def test_no_entry_reports_a_metric_with_zero_denominator() -> None:
    """The sweep script omits recall/precision for an entity type with no
    ground-truth spans / no detections respectively (never a misleading
    0/0 "0.0") -- every score present must have come from at least one
    real comparison. This test can't see the denominators directly (only
    the committed artifact, not the sweep's internal counters), but every
    present per_entity entry must be non-empty -- an empty {} would mean
    the sweep script emitted a type with nothing measurable, which the
    script's own logic is supposed to skip entirely."""
    entries = _load_benchmarks()
    for entry in entries:
        per_entity = entry["per_entity"]
        assert isinstance(per_entity, dict)
        for entity_type, scores in per_entity.items():
            assert scores, f"empty score entry for {entity_type!r} in {entry}"


def test_benchmarks_are_regenerated_deterministically() -> None:
    """Re-running the sweep must produce byte-identical output to the
    committed file (CLAUDE.md section 4: no unseeded randomness -- spaCy
    inference is deterministic for fixed weights). Calls sweep() directly
    via a subprocess, not main() -- matching test_redaction_corpus.py's
    convention for generator scripts, and deliberately never writing to
    the real committed path as a test side effect."""
    committed = _load_benchmarks()

    script = REPO_ROOT / "scripts" / "sweep_redaction_thresholds.py"
    invocation = f"""
import sys
sys.path.insert(0, {str(script.parent)!r})
import sweep_redaction_thresholds as m
import json
print(json.dumps(m.sweep()))
"""
    result = subprocess.run(
        [sys.executable, "-c", invocation],
        capture_output=True,
        text=True,
        check=True,
        cwd=REPO_ROOT,
    )
    regenerated = json.loads(result.stdout)
    assert regenerated == committed
