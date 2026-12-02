"""domains/<pack>/fixtures.yaml -- the declared schema a synthetic
generator reads to produce non-prod fixtures for a domain pack
(PHASE_7_PLAN.md section 1).

Every generated column is EXPLICITLY declared here -- there is no
dtype-driven or name-inferred fallback for an undeclared field. This
mirrors the project's established "declared, never inferred" instinct
(CLAUDE.md section 2: structured-code format is declared, never sniffed
from data) applied to a new surface: an operator onboarding a pack writes
exactly the columns they want generated and exactly which Faker provider
produces each one. A field absent from `fields` is simply never
generated -- not silently defaulted to something that looks plausible but
was not asked for.

Faker output is non-personal by construction: pure fabrication  # noqa: claim-reviewed
from locale rules, no real record ever supplied as input
(PHASE_7_PLAN.md section 1's table). This is the one synthetic-data
claim this project can make without further measurement; SDV-generated
data (an optional, later capability) is not non-personal until it  # noqa: claim-reviewed
has been measured -- section 1's "synthetic != non-personal" line.  # noqa: claim-reviewed
This module produces Faker output only, so the claim above is reviewed
and accurate for everything this file's config drives.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from privacy_engine.core.errors import FixtureConfigError


class FieldFakerSpec(BaseModel):
    """One column's generation rule: a Faker instance method name plus
    the keyword arguments passed to it, e.g. `provider: "date_of_birth"`,
    `params: {minimum_age: 18, maximum_age: 90}`. `provider` is resolved
    against a real `faker.Faker` instance at generation time
    (synth/generator.py) -- not validated against a hardcoded provider
    list here, since Faker's provider set is large, locale-dependent, and
    not something this module should have to keep in sync with Faker's
    own releases."""

    model_config = ConfigDict(frozen=True)

    provider: str
    params: dict[str, object] = {}

    @field_validator("provider")
    @classmethod
    def _provider_not_private(cls, v: str) -> str:
        if not v or v.startswith("_"):
            raise ValueError(
                f"provider {v!r} must be a public Faker method name (not private/dunder)"
            )
        return v


class FixturesConfig(BaseModel):
    """The full contents of one domain pack's fixtures.yaml."""

    model_config = ConfigDict(frozen=True)

    version: int
    locale: str = "en_US"
    row_count: int
    seed: int
    fields: dict[str, FieldFakerSpec]

    @field_validator("row_count")
    @classmethod
    def _row_count_positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("row_count must be positive")
        return v

    @field_validator("fields")
    @classmethod
    def _fields_not_empty(cls, v: dict[str, FieldFakerSpec]) -> dict[str, FieldFakerSpec]:
        if not v:
            raise ValueError("fields must declare at least one column")
        return v


def load_fixtures_config(path: Path) -> FixturesConfig:
    """Fails closed exactly like classify/taxonomy.py's load_taxonomy and
    policy/loader.py's load_policy: an unreadable file, malformed YAML,
    or a schema-invalid mapping all raise FixtureConfigError rather than
    returning a partial or best-effort config."""
    try:
        raw = path.read_text()
    except OSError as exc:
        raise FixtureConfigError(f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise FixtureConfigError(f"malformed YAML: {exc}", path=str(path)) from exc

    if not isinstance(loaded, dict):
        raise FixtureConfigError("fixtures file must contain a YAML mapping", path=str(path))

    try:
        return FixturesConfig.model_validate(loaded)
    except ValidationError as exc:
        raise FixtureConfigError(str(exc), path=str(path)) from exc
