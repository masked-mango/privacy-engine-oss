from pathlib import Path

import pytest

from privacy_engine.core.errors import PolicyError
from privacy_engine.transforms.identifiers import load_identifiers

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_real_base_identifiers_file_loads() -> None:
    config = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    assert set(config.structured_codes) == {"uk_postcode", "us_zip", "in_pin"}


def test_uk_postcode_format_shape() -> None:
    config = load_identifiers(REPO_ROOT / "domains" / "_base" / "identifiers.yaml")
    uk = config.structured_codes["uk_postcode"]
    assert uk.normalise.upper is True
    assert uk.normalise.collapse_whitespace is True
    assert set(uk.levels) == {"area", "district", "sector"}


def test_missing_file_raises_transform_config_error() -> None:
    with pytest.raises(PolicyError):
        load_identifiers(REPO_ROOT / "domains" / "_base" / "does_not_exist.yaml")


def test_malformed_yaml_raises_transform_config_error(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text("structured_codes:\n  bad: [unterminated\n")
    with pytest.raises(PolicyError):
        load_identifiers(bad)


def test_non_mapping_yaml_raises_transform_config_error(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text("- just\n- a\n- list\n")
    with pytest.raises(PolicyError):
        load_identifiers(bad)


def test_empty_levels_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text(
        """
structured_codes:
  broken:
    pattern: '^[0-9]+$'
    levels: {}
"""
    )
    with pytest.raises(PolicyError):
        load_identifiers(bad)


def test_level_pattern_with_wrong_group_count_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text(
        """
structured_codes:
  broken:
    pattern: '^[0-9]+$'
    levels:
      no_groups: '^[0-9]+'
"""
    )
    with pytest.raises(PolicyError, match="capture group"):
        load_identifiers(bad)


def test_level_pattern_with_two_groups_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text(
        """
structured_codes:
  broken:
    pattern: '^[0-9]+$'
    levels:
      two_groups: '^([0-9])([0-9])'
"""
    )
    with pytest.raises(PolicyError, match="capture group"):
        load_identifiers(bad)


def test_invalid_level_regex_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text(
        """
structured_codes:
  broken:
    pattern: '^[0-9]+$'
    levels:
      bad_level: '['
"""
    )
    with pytest.raises(PolicyError, match="invalid regex pattern"):
        load_identifiers(bad)


def test_invalid_pattern_regex_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "identifiers.yaml"
    bad.write_text(
        """
structured_codes:
  broken:
    pattern: '['
    levels:
      x: '^([0-9])'
"""
    )
    with pytest.raises(PolicyError):
        load_identifiers(bad)


def test_default_normalise_is_all_false(tmp_path: Path) -> None:
    ok = tmp_path / "identifiers.yaml"
    ok.write_text(
        """
structured_codes:
  simple:
    pattern: '^[0-9]{3}$'
    levels:
      full: '^([0-9]{3})'
"""
    )
    config = load_identifiers(ok)
    assert config.structured_codes["simple"].normalise.upper is False
    assert config.structured_codes["simple"].normalise.collapse_whitespace is False
