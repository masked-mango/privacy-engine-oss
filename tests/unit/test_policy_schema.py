"""policy/schema.py: Justification, PolicyRule, Policy. Loader-level
(YAML-file) tests live in test_policy_loader.py; this file constructs
models directly."""

from __future__ import annotations

import datetime as dt

import pytest
from pydantic import ValidationError

from privacy_engine.core.models import Category
from privacy_engine.policy.schema import (
    Justification,
    Policy,
    PolicyRule,
    SuppressRareConfig,
    TransformLevel,
)

_MINIMAL_VALIDATION: dict[str, object] = {
    "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
    "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
}

_FULL_CATEGORY_FALLBACK = {
    Category.DIRECT_IDENTIFIER: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
    Category.QUASI_IDENTIFIER: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
    Category.SENSITIVE_ATTRIBUTE: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
    Category.FREE_TEXT: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
    Category.SPECIAL_CATEGORY: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
    Category.NON_SENSITIVE: PolicyRule(levels=[TransformLevel(action="passthrough")]),
    Category.UNCLASSIFIED: PolicyRule(levels=[TransformLevel(action="suppress_column")]),
}


def _justification(**overrides: object) -> Justification:
    defaults: dict[str, object] = {
        "article_6_basis": "Art. 6(1)(f) legitimate interests",
        "article_9_condition": "Art. 9(2)(h) health or social care management",
        "author": "i.ema",
        "recorded_on": dt.date(2026, 8, 10),
        "note": "Agreed with the DPO.",
    }
    defaults.update(overrides)
    return Justification(**defaults)  # type: ignore[arg-type]


def test_justification_accepts_all_fields() -> None:
    j = _justification()
    assert j.article_6_basis == "Art. 6(1)(f) legitimate interests"
    assert j.recorded_on == dt.date(2026, 8, 10)


@pytest.mark.parametrize("field", ["article_6_basis", "article_9_condition", "author", "note"])
def test_justification_rejects_blank_string_fields(field: str) -> None:
    with pytest.raises(ValidationError):
        _justification(**{field: "   "})


def test_justification_missing_field_rejected() -> None:
    with pytest.raises(ValidationError):
        Justification(
            article_6_basis="Art. 6(1)(f)",
            article_9_condition="Art. 9(2)(h)",
            author="i.ema",
            # recorded_on missing
            note="note",
        )  # type: ignore[call-arg]


def test_policy_rule_justification_is_optional() -> None:
    rule = PolicyRule(levels=[TransformLevel(action="suppress_column")])
    assert rule.justification is None


def test_policy_rule_accepts_a_justification() -> None:
    rule = PolicyRule(
        levels=[TransformLevel(action="generalise_date", config={"granularity": "year"})],
        justification=_justification(),
    )
    assert rule.justification is not None
    assert rule.justification.author == "i.ema"


def test_policy_rule_empty_levels_rejected() -> None:
    with pytest.raises(ValidationError):
        PolicyRule(levels=[])


def test_policy_rule_key_in_pseudonymise_config_rejected() -> None:
    with pytest.raises(ValidationError):
        PolicyRule(levels=[TransformLevel(action="pseudonymise", config={"key": "nope"})])


def test_policy_category_fallback_requires_special_category() -> None:
    incomplete = dict(_FULL_CATEGORY_FALLBACK)
    del incomplete[Category.SPECIAL_CATEGORY]
    with pytest.raises(ValidationError, match="special_category"):
        Policy(
            version=1,
            domain="test",
            rules={},
            category_fallback=incomplete,
            validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
        )


def test_policy_category_fallback_does_not_require_prohibited() -> None:
    policy = Policy(
        version=1,
        domain="test",
        rules={},
        category_fallback=_FULL_CATEGORY_FALLBACK,
        validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
    )
    assert Category.PROHIBITED not in policy.category_fallback


def test_policy_output_allowlist_defaults_to_none() -> None:
    policy = Policy(
        version=1,
        domain="test",
        rules={},
        category_fallback=_FULL_CATEGORY_FALLBACK,
        validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
    )
    assert policy.output_allowlist is None


def test_suppress_rare_config_k_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        SuppressRareConfig(k=0, quasi_id_rules=["dob_exact"])


def test_suppress_rare_config_quasi_id_rules_must_not_be_empty() -> None:
    with pytest.raises(ValidationError):
        SuppressRareConfig(k=5, quasi_id_rules=[])


def test_policy_output_allowlist_can_be_set() -> None:
    policy = Policy(
        version=1,
        domain="test",
        rules={},
        category_fallback=_FULL_CATEGORY_FALLBACK,
        output_allowlist=["first_name", "postcode"],
        validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
    )
    assert policy.output_allowlist == ["first_name", "postcode"]


def test_policy_subject_id_field_defaults_to_none() -> None:
    policy = Policy(
        version=1,
        domain="test",
        rules={},
        category_fallback=_FULL_CATEGORY_FALLBACK,
        validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
    )
    assert policy.subject_id_field is None


def test_policy_subject_id_field_can_be_set() -> None:
    policy = Policy(
        version=1,
        domain="test",
        rules={},
        category_fallback=_FULL_CATEGORY_FALLBACK,
        subject_id_field="policy_number",
        validation=_MINIMAL_VALIDATION,  # type: ignore[arg-type]
    )
    assert policy.subject_id_field == "policy_number"


# --- ValidationConfig / ValidationCheckConfig / ValidationThresholds -------


def test_validation_check_config_weight_optional_when_disabled() -> None:
    from privacy_engine.policy.schema import ValidationCheckConfig

    cfg = ValidationCheckConfig(enabled=False)
    assert cfg.weight is None


def test_validation_check_config_accepts_a_weight() -> None:
    from privacy_engine.policy.schema import ValidationCheckConfig

    cfg = ValidationCheckConfig(enabled=True, weight=0.4)
    assert cfg.weight == 0.4


def test_validation_thresholds_has_no_low_key() -> None:
    from privacy_engine.policy.schema import ValidationThresholds

    t = ValidationThresholds(medium=0.25, high=0.5, critical=0.75)
    assert not hasattr(t, "low")


def test_policy_validation_is_required() -> None:
    with pytest.raises(ValidationError, match="validation"):
        Policy(version=1, domain="test", rules={}, category_fallback=_FULL_CATEGORY_FALLBACK)  # type: ignore[call-arg]


def test_policy_validation_population_size_optional() -> None:
    from privacy_engine.policy.schema import ValidationConfig

    cfg = ValidationConfig(
        checks={"k_anonymity": {"enabled": True, "weight": 1.0}},  # type: ignore[dict-item]
        thresholds={"medium": 0.25, "high": 0.5, "critical": 0.75},  # type: ignore[arg-type]
    )
    assert cfg.population_size is None
    assert cfg.k is None


# --- ValidationConfig.l_threshold (YAML key 'l', Python attribute
# l_threshold -- E741 forced the alias, see the field's own docstring) --


def test_l_threshold_defaults_to_none() -> None:
    from privacy_engine.policy.schema import ValidationConfig

    cfg = ValidationConfig(
        checks={"k_anonymity": {"enabled": True, "weight": 1.0}},  # type: ignore[dict-item]
        thresholds={"medium": 0.25, "high": 0.5, "critical": 0.75},  # type: ignore[arg-type]
    )
    assert cfg.l_threshold is None


def test_l_threshold_settable_via_its_yaml_alias() -> None:
    """The alias is what a YAML-sourced dict actually uses -- 'l', not
    'l_threshold' -- so construction must accept the alias by default
    (aliases are used for validation unless populate_by_name allows the
    Python name too)."""
    from privacy_engine.policy.schema import ValidationConfig

    cfg = ValidationConfig(
        checks={"k_anonymity": {"enabled": True, "weight": 1.0}},  # type: ignore[dict-item]
        thresholds={"medium": 0.25, "high": 0.5, "critical": 0.75},  # type: ignore[arg-type]
        l=3,  # type: ignore[call-arg]
    )
    assert cfg.l_threshold == 3


def test_l_threshold_settable_via_its_python_attribute_name() -> None:
    """populate_by_name=True on ValidationConfig.model_config means the
    Python-side name l_threshold works too, not just the YAML alias."""
    from privacy_engine.policy.schema import ValidationConfig

    cfg = ValidationConfig(
        checks={"k_anonymity": {"enabled": True, "weight": 1.0}},  # type: ignore[dict-item]
        thresholds={"medium": 0.25, "high": 0.5, "critical": 0.75},  # type: ignore[arg-type]
        l_threshold=5,
    )
    assert cfg.l_threshold == 5
