from pathlib import Path

import pytest

from privacy_engine.classify.taxonomy import load_taxonomy
from privacy_engine.core.errors import TaxonomyError

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_real_insurance_pack_loads() -> None:
    taxonomy = load_taxonomy(REPO_ROOT / "domains" / "insurance" / "taxonomy.yaml")
    assert taxonomy.domain == "insurance"
    assert len(taxonomy.rules) == 36
    assert len({rule.id for rule in taxonomy.rules}) == 36


def test_real_hr_pack_loads() -> None:
    taxonomy = load_taxonomy(REPO_ROOT / "domains" / "hr" / "taxonomy.yaml")
    assert taxonomy.domain == "hr"
    assert len(taxonomy.rules) == 5


def test_missing_file_raises_taxonomy_error() -> None:
    with pytest.raises(TaxonomyError):
        load_taxonomy(REPO_ROOT / "domains" / "does_not_exist" / "taxonomy.yaml")


def test_malformed_yaml_raises_taxonomy_error_not_raw_yaml_error(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text("version: 1\n  domain: broken indentation [\n")
    with pytest.raises(TaxonomyError):
        load_taxonomy(bad)


def test_non_mapping_yaml_raises_taxonomy_error(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text("- just\n- a\n- list\n")
    with pytest.raises(TaxonomyError):
        load_taxonomy(bad)


def test_duplicate_rule_ids_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules:
  - id: dup
    category: direct_identifier
    match_type: exact
    pattern: "a"
    description: "first"
  - id: dup
    category: quasi_identifier
    match_type: exact
    pattern: "b"
    description: "second"
"""
    )
    with pytest.raises(TaxonomyError, match="duplicate"):
        load_taxonomy(bad)


def test_category_unclassified_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules:
  - id: r1
    category: unclassified
    match_type: exact
    pattern: "a"
    description: "not allowed"
"""
    )
    with pytest.raises(TaxonomyError):
        load_taxonomy(bad)


def test_invalid_regex_pattern_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules:
  - id: r1
    category: direct_identifier
    match_type: regex
    pattern: "["
    description: "invalid regex"
"""
    )
    with pytest.raises(TaxonomyError):
        load_taxonomy(bad)


def test_obvious_exact_exact_conflict_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules:
  - id: r1
    category: direct_identifier
    match_type: exact
    pattern: "salary"
    description: "first"
  - id: r2
    category: sensitive_attribute
    match_type: exact
    pattern: "salary"
    description: "conflicting"
"""
    )
    with pytest.raises(TaxonomyError, match="disagree on category"):
        load_taxonomy(bad)


def test_exact_exact_same_category_duplicate_is_not_a_conflict(tmp_path: Path) -> None:
    """A harmless duplicate -- two exact rules, same pattern, same
    category -- is not a load-time error."""
    ok = tmp_path / "taxonomy.yaml"
    ok.write_text(
        """
version: 1
domain: test
rules:
  - id: r1
    category: direct_identifier
    match_type: exact
    pattern: "salary"
    description: "first"
  - id: r2
    category: direct_identifier
    match_type: exact
    pattern: "salary"
    description: "harmless duplicate"
"""
    )
    taxonomy = load_taxonomy(ok)
    assert len(taxonomy.rules) == 2


def _union_group_yaml(
    *,
    group_a: str = "g",
    group_b: str = "g",
    category_a: str = "special_category",
    category_b: str = "quasi_identifier",
    match_type_a: str = "exact",
    match_type_b: str = "exact",
) -> str:
    return f"""
version: 1
domain: test
rules:
  - id: r1
    category: {category_a}
    match_type: {match_type_a}
    pattern: "condition"
    description: "first"
    union_group: {group_a}
  - id: r2
    category: {category_b}
    match_type: {match_type_b}
    pattern: "condition"
    description: "second"
    union_group: {group_b}
"""


def test_same_pattern_different_category_same_union_group_allowed(tmp_path: Path) -> None:
    ok = tmp_path / "taxonomy.yaml"
    ok.write_text(_union_group_yaml())
    taxonomy = load_taxonomy(ok)
    assert len(taxonomy.rules) == 2
    assert taxonomy.rules[0].union_group == "g"
    assert taxonomy.rules[1].union_group == "g"


def test_same_pattern_different_category_different_union_group_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(_union_group_yaml(group_a="g1", group_b="g2"))
    with pytest.raises(TaxonomyError, match="do not share a union_group"):
        load_taxonomy(bad)


def test_union_group_single_participant_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules:
  - id: r1
    category: special_category
    match_type: exact
    pattern: "condition"
    description: "lone member"
    union_group: g
"""
    )
    with pytest.raises(TaxonomyError, match="only one participant"):
        load_taxonomy(bad)


def test_union_group_single_category_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(_union_group_yaml(category_a="special_category", category_b="special_category"))
    with pytest.raises(TaxonomyError, match="spans only one category"):
        load_taxonomy(bad)


def test_union_group_cross_tier_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "taxonomy.yaml"
    bad.write_text(_union_group_yaml(match_type_a="exact", match_type_b="regex"))
    with pytest.raises(TaxonomyError, match="more than one match_type"):
        load_taxonomy(bad)
