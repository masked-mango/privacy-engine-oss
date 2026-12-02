"""synth/config.py -- FixturesConfig schema and load_fixtures_config
(PHASE_7_PLAN.md section 1)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from privacy_engine.core.errors import FixtureConfigError
from privacy_engine.synth.config import FieldFakerSpec, FixturesConfig, load_fixtures_config

_VALID_YAML = """
version: 1
locale: en_GB
row_count: 10
seed: 42
fields:
  first_name:
    provider: first_name
  age:
    provider: random_int
    params:
      min: 18
      max: 90
"""


def test_load_fixtures_config_parses_a_valid_file(tmp_path: Path) -> None:
    path = tmp_path / "fixtures.yaml"
    path.write_text(_VALID_YAML)

    config = load_fixtures_config(path)

    assert config.version == 1
    assert config.locale == "en_GB"
    assert config.row_count == 10
    assert config.seed == 42
    assert set(config.fields) == {"first_name", "age"}
    assert config.fields["age"].provider == "random_int"
    assert config.fields["age"].params == {"min": 18, "max": 90}


def test_load_fixtures_config_raises_on_unreadable_file(tmp_path: Path) -> None:
    with pytest.raises(FixtureConfigError, match="could not read file"):
        load_fixtures_config(tmp_path / "does-not-exist.yaml")


def test_load_fixtures_config_raises_on_malformed_yaml(tmp_path: Path) -> None:
    path = tmp_path / "fixtures.yaml"
    path.write_text("not: [valid, yaml")
    with pytest.raises(FixtureConfigError, match="malformed YAML"):
        load_fixtures_config(path)


def test_load_fixtures_config_raises_when_top_level_is_not_a_mapping(tmp_path: Path) -> None:
    path = tmp_path / "fixtures.yaml"
    path.write_text("- just\n- a\n- list\n")
    with pytest.raises(FixtureConfigError, match="must contain a YAML mapping"):
        load_fixtures_config(path)


def test_load_fixtures_config_raises_on_schema_invalid_content(tmp_path: Path) -> None:
    path = tmp_path / "fixtures.yaml"
    path.write_text("version: 1\nrow_count: 10\nseed: 1\nfields: {}\n")  # empty fields
    with pytest.raises(FixtureConfigError):
        load_fixtures_config(path)


def test_row_count_must_be_positive() -> None:
    with pytest.raises(ValidationError, match="row_count"):
        FixturesConfig(
            version=1,
            row_count=0,
            seed=1,
            fields={"x": FieldFakerSpec(provider="word")},
        )


def test_fields_must_not_be_empty() -> None:
    with pytest.raises(ValidationError, match="fields"):
        FixturesConfig(version=1, row_count=10, seed=1, fields={})


@pytest.mark.parametrize("bad_provider", ["", "_private", "__dunder__"])
def test_provider_rejects_private_or_empty_names(bad_provider: str) -> None:
    with pytest.raises(ValidationError, match="provider"):
        FieldFakerSpec(provider=bad_provider)


def test_locale_defaults_to_en_us() -> None:
    config = FixturesConfig(
        version=1, row_count=1, seed=1, fields={"x": FieldFakerSpec(provider="word")}
    )
    assert config.locale == "en_US"


def test_params_defaults_to_empty_dict() -> None:
    spec = FieldFakerSpec(provider="word")
    assert spec.params == {}
