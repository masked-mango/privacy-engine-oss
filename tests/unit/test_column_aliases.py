"""io/sources/aliasing.py: load_column_aliases(), _resolve_renames(), and
AliasedSource. No domain terms used in test data beyond illustrative
generic names -- the architecture test's banned-term list is enforced on
src/, not tests/, but staying generic here keeps this file trivially
reusable as a template for future domain packs.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.errors import ColumnAliasError
from privacy_engine.core.models import Field, FieldDType
from privacy_engine.io.sources.aliasing import (
    AliasedSource,
    ColumnAliasMap,
    apply_column_aliases,
    load_column_aliases,
)


class _FakeSource:
    def __init__(self, columns: list[str]) -> None:
        self._df = pl.DataFrame({c: ["x", "y"] for c in columns})

    @property
    def source_id(self) -> str:
        return "fake"

    def read_schema(self) -> list[Field]:
        return [
            Field(name=name, dtype=FieldDType.STRING, position=i)
            for i, name in enumerate(self._df.columns)
        ]

    def read(self) -> pl.LazyFrame:
        return self._df.lazy()


def test_load_column_aliases_returns_none_when_file_missing(tmp_path: Path) -> None:
    assert load_column_aliases(tmp_path / "column_aliases.yaml") is None


def test_load_column_aliases_loads_a_valid_file(tmp_path: Path) -> None:
    path = tmp_path / "column_aliases.yaml"
    path.write_text(
        """
version: 1
domain: test
aliases:
  canonical_a: [rawA, raw_a_alt]
  canonical_b: [rawB]
"""
    )
    config = load_column_aliases(path)
    assert config is not None
    assert config.aliases["canonical_a"] == ["rawA", "raw_a_alt"]


def test_load_column_aliases_malformed_yaml_raises(tmp_path: Path) -> None:
    path = tmp_path / "column_aliases.yaml"
    path.write_text("version: 1\n  domain: broken [\n")
    with pytest.raises(ColumnAliasError):
        load_column_aliases(path)


def test_load_column_aliases_not_a_mapping_raises(tmp_path: Path) -> None:
    path = tmp_path / "column_aliases.yaml"
    path.write_text("- just\n- a\n- list\n")
    with pytest.raises(ColumnAliasError):
        load_column_aliases(path)


def test_empty_alternates_list_rejected(tmp_path: Path) -> None:
    path = tmp_path / "column_aliases.yaml"
    path.write_text(
        """
version: 1
domain: test
aliases:
  canonical_a: []
"""
    )
    with pytest.raises(ColumnAliasError):
        load_column_aliases(path)


def test_ambiguous_alternate_rejected(tmp_path: Path) -> None:
    path = tmp_path / "column_aliases.yaml"
    path.write_text(
        """
version: 1
domain: test
aliases:
  canonical_a: [shared]
  canonical_b: [shared]
"""
    )
    with pytest.raises(ColumnAliasError):
        load_column_aliases(path)


def _alias_map(**aliases: list[str]) -> ColumnAliasMap:
    return ColumnAliasMap(version=1, domain="test", aliases=aliases)


def test_aliased_source_renames_schema_and_data() -> None:
    inner = _FakeSource(["rawA", "untouched"])
    alias_map = _alias_map(canonical_a=["rawA"])
    source = AliasedSource(inner, alias_map)

    fields = source.read_schema()
    assert [f.name for f in fields] == ["canonical_a", "untouched"]

    collected = source.read().collect()
    assert collected.columns == ["canonical_a", "untouched"]


def test_aliased_source_is_a_noop_when_nothing_matches() -> None:
    inner = _FakeSource(["already_canonical"])
    alias_map = _alias_map(canonical_a=["rawA"])
    source = AliasedSource(inner, alias_map)

    assert source.renames == {}
    assert source.read_schema()[0].name == "already_canonical"


def test_aliased_source_matching_is_case_insensitive() -> None:
    inner = _FakeSource(["RAWA"])
    alias_map = _alias_map(canonical_a=["rawA"])
    source = AliasedSource(inner, alias_map)
    assert source.renames == {"RAWA": "canonical_a"}


def test_aliased_source_already_canonical_column_is_not_renamed() -> None:
    """A raw column literally named 'canonical_a' is left alone even if
    some OTHER alternate also maps to canonical_a -- it's already
    correct."""
    inner = _FakeSource(["canonical_a"])
    alias_map = _alias_map(canonical_a=["rawA"])
    source = AliasedSource(inner, alias_map)
    assert source.renames == {}


def test_aliased_source_collision_raises() -> None:
    """Both 'rawA' and 'canonical_a' present -- renaming rawA would
    collide onto the column that's already named canonical_a. Fails
    loudly rather than silently dropping one."""
    inner = _FakeSource(["rawA", "canonical_a"])
    alias_map = _alias_map(canonical_a=["rawA"])
    source = AliasedSource(inner, alias_map)
    with pytest.raises(ColumnAliasError):
        _ = source.renames


def test_apply_column_aliases_returns_source_unchanged_when_no_file(tmp_path: Path) -> None:
    inner = _FakeSource(["rawA"])
    source, renames = apply_column_aliases(inner, domains_root=tmp_path, domain_pack="nopack")
    assert source is inner
    assert renames == {}


def test_apply_column_aliases_wraps_and_renames_when_file_present(tmp_path: Path) -> None:
    pack_dir = tmp_path / "mypack"
    pack_dir.mkdir()
    (pack_dir / "column_aliases.yaml").write_text(
        """
version: 1
domain: mypack
aliases:
  canonical_a: [rawA]
"""
    )
    inner = _FakeSource(["rawA"])
    source, renames = apply_column_aliases(inner, domains_root=tmp_path, domain_pack="mypack")
    assert renames == {"rawA": "canonical_a"}
    assert source.read_schema()[0].name == "canonical_a"
