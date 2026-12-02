"""load_policy() -- mirrors classify/taxonomy.py's load_taxonomy() test
shape. Tested against the real insurance/hr/healthcare packs at
domains/<pack>/policy.yaml -- load_policy() only cares about content, not
filename, and every real pack's content is already Policy-schema-compatible
(special_category fallback added in Step 2)."""

from pathlib import Path

import pytest

from privacy_engine.core.errors import PolicyError
from privacy_engine.core.models import Category
from privacy_engine.policy.loader import load_policy

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_real_insurance_policy_loads() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    assert policy.domain == "insurance"
    assert "postcode_exact" in policy.rules
    assert policy.suppress_rare is not None
    assert policy.suppress_rare.k == 5
    assert policy.suppress_rare.strategy == "drop"
    assert policy.suppress_rare.quasi_id_rules == ["dob_exact", "postcode_exact"]


def test_real_hr_policy_loads() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "hr" / "policy.yaml")
    assert policy.domain == "hr"
    assert "employee_id_exact" in policy.rules
    assert policy.suppress_rare is not None
    assert policy.suppress_rare.quasi_id_rules == ["dob_exact"]


def test_real_healthcare_policy_loads() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "healthcare" / "policy.yaml")
    assert policy.domain == "healthcare"
    assert "patient_id_exact" in policy.rules
    assert policy.suppress_rare is not None
    assert policy.suppress_rare.quasi_id_rules == ["dob_exact"]


def test_salary_and_premium_are_retained_not_banded() -> None:
    """Explicit product decision (not a gap): salary/premium are
    passthrough in the real insurance pack, so their original numeric
    dtype survives to the output unchanged."""
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    rule = policy.rules["salary_or_premium_regex"]
    assert rule.levels[0].action == "passthrough"
    assert rule.field_overrides == {}


def test_address_city_insurance_type_and_status_are_explicit_passthrough() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    for rule_id in (
        "address_exact",
        "city_exact",
        "insurance_type_exact",
        "status_exact",
    ):
        assert policy.rules[rule_id].levels[0].action == "passthrough", rule_id


def test_real_insurance_pack_pseudonymises_ssn() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    assert policy.rules["ssn_exact"].levels[0].action == "pseudonymise"


def test_claim_data_direct_identifiers_pseudonymise() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    for rule_id in (
        "policyholder_name_exact",
        "contact_number_exact",
        "doctor_name_exact",
        "hospital_name_exact",
    ):
        assert policy.rules[rule_id].levels[0].action == "pseudonymise", rule_id


def test_claim_reason_is_suppressed_as_free_text() -> None:
    policy = load_policy(REPO_ROOT / "domains" / "insurance" / "policy.yaml")
    assert policy.rules["claim_reason_exact"].levels[0].action == "suppress_column"


def test_missing_file_raises() -> None:
    with pytest.raises(PolicyError):
        load_policy(REPO_ROOT / "domains" / "does_not_exist" / "policy.yaml")


def test_malformed_yaml_raises(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text("version: 1\n  domain: broken [\n")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_not_a_mapping_raises(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text("- just\n- a\n- list\n")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_missing_category_coverage_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules: {}
category_fallback:
  direct_identifier:
    levels: [{action: suppress_column}]
"""
    )
    with pytest.raises(PolicyError, match="category_fallback missing"):
        load_policy(bad)


def test_missing_special_category_specifically_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        """
version: 1
domain: test
rules: {}
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
"""
    )
    with pytest.raises(PolicyError, match="special_category"):
        load_policy(bad)


_COMPLETE_CATEGORY_FALLBACK_YAML = """
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
"""

_MINIMAL_VALIDATION_YAML = """
validation:
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def test_prohibited_category_not_required_in_category_fallback(tmp_path: Path) -> None:
    ok = tmp_path / "policy.yaml"
    ok.write_text(
        f"""
version: 1
domain: test
rules: {{}}
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
"""
    )
    policy = load_policy(ok)
    assert Category.PROHIBITED not in policy.category_fallback


def test_key_in_pseudonymise_config_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        f"""
version: 1
domain: test
rules:
  some_rule:
    levels:
      - action: pseudonymise
        config: {{key: "should-not-be-here"}}
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
"""
    )
    with pytest.raises(PolicyError, match="key"):
        load_policy(bad)


def test_empty_levels_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        f"""
version: 1
domain: test
rules:
  some_rule:
    levels: []
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
"""
    )
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_suppress_rare_k_must_be_positive(tmp_path: Path) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        f"""
version: 1
domain: test
rules: {{}}
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
suppress_rare:
  k: 0
  quasi_id_rules: [some_rule]
"""
    )
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_output_allowlist_loads_from_yaml(tmp_path: Path) -> None:
    ok = tmp_path / "policy.yaml"
    ok.write_text(
        f"""
version: 1
domain: test
rules: {{}}
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
output_allowlist: [first_name, postcode]
"""
    )
    policy = load_policy(ok)
    assert policy.output_allowlist == ["first_name", "postcode"]


def test_justification_loads_from_yaml(tmp_path: Path) -> None:
    ok = tmp_path / "policy.yaml"
    ok.write_text(
        f"""
version: 1
domain: test
rules:
  condition_special:
    levels:
      - action: generalise_date
        config: {{granularity: year}}
    justification:
      article_6_basis: "Art. 6(1)(f) legitimate interests"
      article_9_condition: "Art. 9(2)(h) health or social care management"
      author: "i.ema"
      recorded_on: "2026-08-10"
      note: "Agreed with the DPO."
category_fallback:
{_COMPLETE_CATEGORY_FALLBACK_YAML}
{_MINIMAL_VALIDATION_YAML}
"""
    )
    policy = load_policy(ok)
    justification = policy.rules["condition_special"].justification
    assert justification is not None
    assert justification.author == "i.ema"
