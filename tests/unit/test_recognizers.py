"""transforms/recognizers.py: load_recognizers() and
RecognizersConfig.to_pattern_recognizers(). No domain terms used in test
data beyond illustrative generic names -- the architecture test's
banned-term list is enforced on src/, not tests/, but staying generic
here keeps this file trivially reusable as a template for future domain
packs (mirrors test_column_aliases.py's own note).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from presidio_analyzer import PatternRecognizer

from privacy_engine.core.errors import PolicyError
from privacy_engine.transforms.recognizers import (
    RecognizersConfig,
    load_recognizers,
    recognizer_set_hash,
)


def test_load_recognizers_returns_none_when_file_missing(tmp_path: Path) -> None:
    assert load_recognizers(tmp_path / "recognizers.yaml") is None


def test_load_recognizers_loads_a_valid_file(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text(
        """
version: 1
domain: test
recognizers:
  - entity: WIDGET_ID
    patterns:
      - name: widget_id_format
        regex: '\\bWID-[0-9]{4}\\b'
        score: 0.9
    context: [widget, widget id]
"""
    )
    config = load_recognizers(path)
    assert config is not None
    assert config.recognizers[0].entity == "WIDGET_ID"
    assert config.recognizers[0].patterns[0].regex == r"\bWID-[0-9]{4}\b"
    assert config.recognizers[0].context == ["widget", "widget id"]


def test_load_recognizers_malformed_yaml_raises(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text("version: 1\n  domain: broken [\n")
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_load_recognizers_not_a_mapping_raises(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text("- just\n- a\n- list\n")
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_load_recognizers_invalid_regex_raises(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text(
        """
version: 1
domain: test
recognizers:
  - entity: WIDGET_ID
    patterns:
      - name: bad
        regex: '['
        score: 0.9
"""
    )
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_load_recognizers_score_out_of_range_raises(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text(
        """
version: 1
domain: test
recognizers:
  - entity: WIDGET_ID
    patterns:
      - name: widget_id_format
        regex: '\\bWID-[0-9]{4}\\b'
        score: 1.5
"""
    )
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_load_recognizers_empty_patterns_list_rejected(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text(
        """
version: 1
domain: test
recognizers:
  - entity: WIDGET_ID
    patterns: []
"""
    )
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_load_recognizers_duplicate_entity_names_rejected(tmp_path: Path) -> None:
    path = tmp_path / "recognizers.yaml"
    path.write_text(
        """
version: 1
domain: test
recognizers:
  - entity: WIDGET_ID
    patterns:
      - name: a
        regex: '\\bA[0-9]+\\b'
        score: 0.9
  - entity: WIDGET_ID
    patterns:
      - name: b
        regex: '\\bB[0-9]+\\b'
        score: 0.9
"""
    )
    with pytest.raises(PolicyError):
        load_recognizers(path)


def test_to_pattern_recognizers_builds_presidio_recognizers() -> None:
    config = RecognizersConfig.model_validate(
        {
            "version": 1,
            "domain": "test",
            "recognizers": [
                {
                    "entity": "WIDGET_ID",
                    "patterns": [
                        {"name": "widget_id_format", "regex": r"\bWID-[0-9]{4}\b", "score": 0.9}
                    ],
                    "context": ["widget"],
                }
            ],
        }
    )
    recognizers = config.to_pattern_recognizers()
    assert len(recognizers) == 1
    assert isinstance(recognizers[0], PatternRecognizer)
    assert recognizers[0].supported_entities == ["WIDGET_ID"]


def test_to_pattern_recognizers_detects_configured_pattern_end_to_end() -> None:
    """A real AnalyzerEngine call, not a mock -- verifies the loaded YAML
    actually produces a working Presidio recognizer, matching this
    project's convention of testing against real library behaviour."""
    from privacy_engine.transforms.redact import _build_analyzer

    config = RecognizersConfig.model_validate(
        {
            "version": 1,
            "domain": "test",
            "recognizers": [
                {
                    "entity": "WIDGET_ID",
                    "patterns": [
                        {"name": "widget_id_format", "regex": r"\bWID-[0-9]{4}\b", "score": 0.9}
                    ],
                }
            ],
        }
    )
    analyzer = _build_analyzer(
        model_name="en_core_web_sm",
        model_version="3.8.0",
        recognizers=config.to_pattern_recognizers(),
    )
    text = "Reference WID-4821 was flagged for review."
    results = analyzer.analyze(text=text, language="en", entities=None, score_threshold=0.5)
    matched = [(r.entity_type, text[r.start : r.end]) for r in results]
    assert ("WIDGET_ID", "WID-4821") in matched


# --- recognizer_set_hash -----------------------------------------------------


def _config(**overrides: object) -> RecognizersConfig:
    base: dict[str, object] = {
        "version": 1,
        "domain": "test",
        "recognizers": [
            {
                "entity": "WIDGET_ID",
                "patterns": [{"name": "p1", "regex": r"\bA\b", "score": 0.9}],
                "context": ["a", "b"],
            }
        ],
    }
    base.update(overrides)
    return RecognizersConfig.model_validate(base)


def test_recognizer_set_hash_none_and_empty_list_are_identical() -> None:
    empty = RecognizersConfig(version=1, domain="test", recognizers=[])
    assert recognizer_set_hash(None) == recognizer_set_hash(empty)


def test_recognizer_set_hash_is_deterministic() -> None:
    assert recognizer_set_hash(_config()) == recognizer_set_hash(_config())


def test_recognizer_set_hash_ignores_version_and_domain() -> None:
    a = _config(version=1, domain="pack_a")
    b = _config(version=99, domain="pack_b")
    assert recognizer_set_hash(a) == recognizer_set_hash(b)


def test_recognizer_set_hash_ignores_context_order() -> None:
    a = _config(
        recognizers=[
            {
                "entity": "WIDGET_ID",
                "patterns": [{"name": "p1", "regex": r"\bA\b", "score": 0.9}],
                "context": ["a", "b"],
            }
        ]
    )
    b = _config(
        recognizers=[
            {
                "entity": "WIDGET_ID",
                "patterns": [{"name": "p1", "regex": r"\bA\b", "score": 0.9}],
                "context": ["b", "a"],
            }
        ]
    )
    assert recognizer_set_hash(a) == recognizer_set_hash(b)


def test_recognizer_set_hash_ignores_recognizer_authoring_order() -> None:
    a = _config(
        recognizers=[
            {"entity": "A", "patterns": [{"name": "p", "regex": "x", "score": 0.9}]},
            {"entity": "B", "patterns": [{"name": "p", "regex": "y", "score": 0.9}]},
        ]
    )
    b = _config(
        recognizers=[
            {"entity": "B", "patterns": [{"name": "p", "regex": "y", "score": 0.9}]},
            {"entity": "A", "patterns": [{"name": "p", "regex": "x", "score": 0.9}]},
        ]
    )
    assert recognizer_set_hash(a) == recognizer_set_hash(b)


def test_recognizer_set_hash_changes_with_a_different_pattern_score() -> None:
    a = _config(
        recognizers=[
            {"entity": "WIDGET_ID", "patterns": [{"name": "p1", "regex": r"\bA\b", "score": 0.9}]}
        ]
    )
    b = _config(
        recognizers=[
            {"entity": "WIDGET_ID", "patterns": [{"name": "p1", "regex": r"\bA\b", "score": 0.5}]}
        ]
    )
    assert recognizer_set_hash(a) != recognizer_set_hash(b)


def test_recognizer_set_hash_changes_with_a_different_entity_name() -> None:
    a = _config(
        recognizers=[{"entity": "A", "patterns": [{"name": "p", "regex": "x", "score": 0.9}]}]
    )
    b = _config(
        recognizers=[{"entity": "B", "patterns": [{"name": "p", "regex": "x", "score": 0.9}]}]
    )
    assert recognizer_set_hash(a) != recognizer_set_hash(b)
