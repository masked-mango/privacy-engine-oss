"""Loading domains/<pack>/recognizers.yaml -- declarative Presidio
PatternRecognizer definitions for structured domain identifiers
(PHASE_4_PLAN.md section 2.3).

Mirrors io/sources/aliasing.py's optional-per-pack loading pattern:
recognizers.yaml is not required, and a pack with no free-text column has
no reason to define one. A present-but-malformed file still raises
PolicyError; only a genuinely absent file means "no pack recognizers
configured".

**Why this exists at all, given transforms/redact.py already has NER.**
NER (spaCy/Presidio's model-based recognizers) finds names, places, and
organisations by learned pattern -- it does not know a domain's own
structured identifier formats, and should not be made to guess them.
Regex is exactly right for a fixed-format code and exactly wrong for a
person's name. Neither alone is redaction (CLAUDE.md section 9's warning
against a regex pass presented as redaction) -- pack recognizers extend
what the analyzer looks for, they do not replace the NER pass.

Loader mirrors classify/taxonomy.py: yaml.safe_load only, every failure
wrapped as a typed PrivacyEngineError, regex compiled at load so a bad
pattern fails at startup rather than silently matching nothing at
runtime.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import yaml
from presidio_analyzer import Pattern, PatternRecognizer
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from privacy_engine.core.errors import PolicyError

RECOGNIZERS_FILENAME = "recognizers.yaml"


class RecognizerPatternSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    regex: str
    score: float

    @field_validator("name")
    @classmethod
    def _name_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("pattern name must not be empty")
        return v

    @field_validator("regex")
    @classmethod
    def _regex_compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"invalid regex pattern {v!r}: {exc}") from exc
        return v

    @field_validator("score")
    @classmethod
    def _score_in_unit_interval(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError(f"score must be in [0.0, 1.0], got {v}")
        return v


class RecognizerDefinition(BaseModel):
    """One structured-identifier recognizer -- 'entity' becomes the
    Presidio entity_type this recognizer's matches are reported as
    (redact.py's 'entities' config filters/selects by this same name).
    'context' is an optional list of nearby words that boost Presidio's
    confidence when they appear near a match -- never required."""

    model_config = ConfigDict(frozen=True)

    entity: str
    patterns: list[RecognizerPatternSpec]
    context: list[str] = []

    @field_validator("entity")
    @classmethod
    def _entity_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("entity must not be empty")
        return v

    @field_validator("patterns")
    @classmethod
    def _patterns_not_empty(cls, v: list[RecognizerPatternSpec]) -> list[RecognizerPatternSpec]:
        if not v:
            raise ValueError("a recognizer must declare at least one pattern")
        return v


class RecognizersConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: int
    domain: str
    recognizers: list[RecognizerDefinition]

    @field_validator("recognizers")
    @classmethod
    def _unique_entity_names(cls, v: list[RecognizerDefinition]) -> list[RecognizerDefinition]:
        entities = [r.entity for r in v]
        if len(entities) != len(set(entities)):
            duplicates = sorted({e for e in entities if entities.count(e) > 1})
            raise ValueError(f"duplicate recognizer entity names: {duplicates}")
        return v

    def to_pattern_recognizers(self) -> list[PatternRecognizer]:
        """Builds fresh Presidio PatternRecognizer instances every call --
        deliberately not cached, matching redact.py's _build_analyzer,
        which itself is never called with a shared/cached recognizer list
        across packs."""
        result: list[PatternRecognizer] = []
        for definition in self.recognizers:
            patterns = [
                Pattern(name=p.name, regex=p.regex, score=p.score) for p in definition.patterns
            ]
            result.append(
                PatternRecognizer(
                    supported_entity=definition.entity,
                    patterns=patterns,
                    context=definition.context or None,
                    supported_language="en",
                )
            )
        return result


def recognizer_set_hash(config: RecognizersConfig | None) -> str:
    """A deterministic fingerprint of exactly what a recognizer set would
    match -- the third element of PHASE_4_PLAN.md section 0.1's benchmark
    lookup key `(model_name, model_version, threshold, recognizer_set_hash)`.
    The single source of truth both the sweep script (which produces
    tests/fixtures/redaction_benchmarks.json) and the runtime startup
    check (policy/validator.py) call -- they must compute byte-identical
    hashes for the same recognizer set, or a benchmarked configuration
    would never be found at startup.

    Only entity/pattern/context content feeds the hash -- 'version' and
    'domain' are metadata about the file, not about what it matches, and
    including them would invalidate a benchmark over a change that alters
    no matching behaviour at all. None and an empty recognizer list hash
    identically -- both mean "NER only, no pack recognizers" and must be
    interchangeable at lookup time (a pack with no recognizers.yaml at all
    vs. one with `recognizers: []` behave identically).

    Canonicalised before hashing (CLAUDE.md section 4): recognizers sorted
    by entity name, patterns sorted by name, context sorted -- YAML
    authoring order must never change the hash.
    """
    if config is None:
        recognizer_dicts: list[dict[str, object]] = []
    else:
        recognizer_dicts = [
            {
                "entity": d.entity,
                "patterns": sorted(
                    ({"name": p.name, "regex": p.regex, "score": p.score} for p in d.patterns),
                    key=lambda p: p["name"],  # type: ignore[arg-type,return-value]
                ),
                "context": sorted(d.context),
            }
            for d in config.recognizers
        ]
    recognizer_dicts.sort(key=lambda d: d["entity"])  # type: ignore[arg-type,return-value]
    canonical = json.dumps(recognizer_dicts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_recognizers(path: Path) -> RecognizersConfig | None:
    """Returns None if `path` doesn't exist -- pack recognizers are
    optional. A file that exists but is malformed or schema-invalid still
    raises PolicyError; only a genuinely absent file means "no pack
    recognizers configured"."""
    if not path.exists():
        return None

    try:
        raw = path.read_text()
    except OSError as exc:
        raise PolicyError(reason=f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(reason=f"malformed YAML: {exc}", path=str(path)) from exc

    if not isinstance(loaded, dict):
        raise PolicyError(reason="recognizers file must contain a YAML mapping", path=str(path))

    try:
        return RecognizersConfig.model_validate(loaded)
    except ValidationError as exc:
        raise PolicyError(reason=str(exc), path=str(path)) from exc
