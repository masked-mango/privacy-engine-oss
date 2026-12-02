"""Loading and validating domains/_base/identifiers.yaml -- shared,
domain-agnostic structured-code format specs.

Mirrors classify/taxonomy.py's loading pattern exactly: yaml.safe_load
only, every failure wrapped as a typed PrivacyEngineError so callers only
ever catch PrivacyEngineError subclasses.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from privacy_engine.core.errors import PolicyError


class NormaliseSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    upper: bool = False
    collapse_whitespace: bool = False


class StructuredCodeFormat(BaseModel):
    """One configuration of the general structured-code truncation
    transform. validation_pattern validates the whole (normalised) value
    via fullmatch; a value that does not fullmatch it is malformed and
    quarantined, never sliced. Each level is a prefix regex with exactly
    one capture group -- named per format, never a character count."""

    model_config = ConfigDict(frozen=True)

    pattern: str
    normalise: NormaliseSpec = NormaliseSpec()
    levels: dict[str, str]

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"invalid regex pattern {v!r}: {exc}") from exc
        return v

    @field_validator("levels")
    @classmethod
    def _levels_not_empty(cls, v: dict[str, str]) -> dict[str, str]:
        if not v:
            raise ValueError("levels must declare at least one named level")
        return v

    @field_validator("levels")
    @classmethod
    def _levels_compile_with_exactly_one_group(cls, v: dict[str, str]) -> dict[str, str]:
        for name, pattern in v.items():
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"level {name!r} has an invalid regex pattern: {exc}") from exc
            if compiled.groups != 1:
                raise ValueError(
                    f"level {name!r} pattern must have exactly one capture group, "
                    f"got {compiled.groups}"
                )
        return v


class IdentifiersConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    structured_codes: dict[str, StructuredCodeFormat]


def load_identifiers(path: Path) -> IdentifiersConfig:
    try:
        raw = path.read_text()
    except OSError as exc:
        raise PolicyError(reason=f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(reason=f"malformed YAML: {exc}", path=str(path)) from exc

    if not isinstance(loaded, dict):
        raise PolicyError(reason="identifiers file must contain a YAML mapping", path=str(path))

    try:
        return IdentifiersConfig.model_validate(loaded)
    except ValidationError as exc:
        raise PolicyError(reason=str(exc), path=str(path)) from exc
