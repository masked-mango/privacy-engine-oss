"""Optional, domain-pack-driven column-name normalisation.

A source may use a different naming convention than a domain pack's
taxonomy expects (e.g. camelCase `birthDate` vs the taxonomy's exact-match
`date_of_birth`). Deciding what a source's columns actually mean is a
data-prep decision specific to a given source/domain pairing, not a
taxonomy or engine concern -- so it lives here, in io/sources/, as an
EXPLICIT, reviewed alias list per domain pack, never a fuzzy matcher.
Guessing a source's field semantics from string similarity is exactly the
kind of ambiguity CLAUDE.md's fail-closed rule (section 1.5) exists to
prevent: an unreviewed guess that happens to be wrong would silently route
a field to the wrong transform.

Aliasing is optional per domain pack: if `domains/<pack>/column_aliases.
yaml` doesn't exist, load_column_aliases() returns None and no renaming
happens -- every existing domain pack (none currently needs this) is
unaffected.

This module itself is fully domain-agnostic: it does generic dict-based
renaming driven entirely by whatever ColumnAliasMap it is given. No domain
term appears in this file outside illustrative docstring prose.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl
import yaml
from pydantic import BaseModel, ValidationError, field_validator, model_validator

from privacy_engine.core.errors import ColumnAliasError
from privacy_engine.core.models import Field
from privacy_engine.core.types import Source

COLUMN_ALIASES_FILENAME = "column_aliases.yaml"


class ColumnAliasMap(BaseModel):
    version: int
    domain: str
    aliases: dict[str, list[str]]
    """canonical column name -> known alternate raw names it may appear as
    in a source. Matching is case-insensitive. Not a fuzzy matcher -- every
    alternate is an explicit, reviewed entry."""

    @field_validator("aliases")
    @classmethod
    def _alternates_not_empty(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for canonical, alternates in value.items():
            if not alternates:
                raise ValueError(f"{canonical!r} declares no alternate names")
        return value

    @model_validator(mode="after")
    def _no_ambiguous_alternate(self) -> ColumnAliasMap:
        seen: dict[str, str] = {}
        for canonical, alternates in self.aliases.items():
            for alt in alternates:
                key = alt.lower()
                prior = seen.get(key)
                if prior is not None and prior != canonical:
                    raise ValueError(
                        f"alternate name {alt!r} is declared for both "
                        f"{prior!r} and {canonical!r} -- ambiguous"
                    )
                seen[key] = canonical
        return self


def load_column_aliases(path: Path) -> ColumnAliasMap | None:
    """Returns None if `path` doesn't exist -- aliasing is optional per
    domain pack. A file that exists but is malformed or schema-invalid
    still raises ColumnAliasError; only a genuinely absent file means "no
    aliasing configured"."""
    if not path.exists():
        return None

    try:
        raw = path.read_text()
    except OSError as exc:
        raise ColumnAliasError(str(path), f"could not read file: {exc}") from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ColumnAliasError(str(path), f"malformed YAML: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ColumnAliasError(str(path), "column_aliases file must contain a YAML mapping")

    try:
        return ColumnAliasMap.model_validate(loaded)
    except ValidationError as exc:
        raise ColumnAliasError(str(path), str(exc)) from exc


def _resolve_renames(raw_names: list[str], alias_map: ColumnAliasMap) -> dict[str, str]:
    """raw source column name -> canonical name, for every raw column that
    matches a known alternate (case-insensitive). A raw column already
    named canonically, or matching nothing declared, is left out (no-op)."""
    alternate_to_canonical: dict[str, str] = {}
    for canonical, alternates in alias_map.aliases.items():
        for alt in alternates:
            alternate_to_canonical[alt.lower()] = canonical

    renames: dict[str, str] = {}
    for raw_name in raw_names:
        if raw_name in alias_map.aliases:
            continue  # already canonical, verbatim
        matched_canonical = alternate_to_canonical.get(raw_name.lower())
        if matched_canonical is not None and matched_canonical != raw_name:
            renames[raw_name] = matched_canonical
    return renames


class AliasedSource:
    """Wraps another Source, renaming columns per a ColumnAliasMap before
    they reach classification or transformation -- both the schema
    (read_schema()) and the actual data (read()) are renamed identically,
    so every downstream component (classifier, transforms, sinks) only
    ever sees canonical names.

    Fails loudly (ColumnAliasError) if applying the renames would collide
    two source columns onto the same final name, rather than silently
    dropping one.
    """

    def __init__(self, inner: Source, alias_map: ColumnAliasMap) -> None:
        self._inner = inner
        self._alias_map = alias_map
        self._renames: dict[str, str] | None = None
        self._raw_fields: list[Field] | None = None

    def _ensure_resolved(self) -> None:
        if self._renames is not None:
            return
        fields = self._inner.read_schema()
        raw_names = [f.name for f in fields]
        computed = _resolve_renames(raw_names, self._alias_map)
        final_names = [computed.get(name, name) for name in raw_names]
        if len(final_names) != len(set(final_names)):
            dupes = sorted({n for n in final_names if final_names.count(n) > 1})
            raise ColumnAliasError(
                self._inner.source_id,
                f"applying column aliases would produce duplicate column names: {dupes}",
            )
        self._raw_fields = fields
        self._renames = computed

    @property
    def renames(self) -> dict[str, str]:
        """The rename map actually resolved against the inner source's
        real schema -- empty if nothing matched. Resolved once, lazily."""
        self._ensure_resolved()
        assert self._renames is not None
        return self._renames

    @property
    def source_id(self) -> str:
        return self._inner.source_id

    def read_schema(self) -> list[Field]:
        self._ensure_resolved()
        assert self._raw_fields is not None
        assert self._renames is not None
        return [
            Field(name=self._renames.get(f.name, f.name), dtype=f.dtype, position=f.position)
            for f in self._raw_fields
        ]

    def read(self) -> pl.LazyFrame:
        self._ensure_resolved()
        assert self._renames is not None
        data = self._inner.read()
        if not self._renames:
            return data
        return data.rename(self._renames)


def apply_column_aliases(
    source: Source, *, domains_root: Path, domain_pack: str
) -> tuple[Source, dict[str, str]]:
    """Wraps `source` with column-alias normalisation if
    `domains/<domain_pack>/column_aliases.yaml` exists; otherwise returns
    `source` unchanged. Always returns the resolved rename map alongside
    (empty if no aliasing applies), so callers can log or report it
    without needing an isinstance check."""
    path = domains_root / domain_pack / COLUMN_ALIASES_FILENAME
    alias_map = load_column_aliases(path)
    if alias_map is None:
        return source, {}
    aliased = AliasedSource(source, alias_map)
    return aliased, aliased.renames
