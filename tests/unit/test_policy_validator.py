"""validate_policy_against_taxonomy() -- PHASE_2_PLAN.md section 10's
checklist, reproduced as literal test cases."""

from __future__ import annotations

import datetime as dt

import pytest

from privacy_engine.classify.taxonomy import MatchType, Taxonomy, TaxonomyRule
from privacy_engine.core.errors import PolicyError
from privacy_engine.core.models import Category
from privacy_engine.policy.schema import Justification, Policy, PolicyRule, TransformLevel
from privacy_engine.policy.validator import validate_policy_against_taxonomy
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    RedactionBenchmarkEntry,
)


def _trule(
    id: str,
    category: Category,
    pattern: str = "x",
    match_type: MatchType = MatchType.EXACT,
    union_group: str | None = None,
) -> TaxonomyRule:
    return TaxonomyRule(
        id=id,
        category=category,
        match_type=match_type,
        pattern=pattern,
        description="test",
        union_group=union_group,
    )


def _taxonomy(rules: list[TaxonomyRule]) -> Taxonomy:
    return Taxonomy(version=1, domain="test", rules=rules)


def _ladder(*actions_and_config: str | dict[str, object]) -> PolicyRule:
    """_ladder("passthrough") -> one level.
    _ladder("passthrough", "suppress_column") -> two levels, no config.
    _ladder(("generalise_date", {"granularity": "year"})) -> one level w/ config."""
    levels = []
    for item in actions_and_config:
        if isinstance(item, tuple):
            action, config = item
            levels.append(TransformLevel(action=action, config=config))
        else:
            levels.append(TransformLevel(action=item))
    return PolicyRule(levels=levels)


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


def _fallback(**overrides: PolicyRule) -> dict[Category, PolicyRule]:
    base = {
        Category.DIRECT_IDENTIFIER: _ladder("suppress_column"),
        Category.QUASI_IDENTIFIER: _ladder("suppress_column"),
        Category.SENSITIVE_ATTRIBUTE: _ladder("suppress_column"),
        Category.FREE_TEXT: _ladder("suppress_column"),
        Category.SPECIAL_CATEGORY: _ladder("suppress_column"),
        Category.NON_SENSITIVE: _ladder("passthrough"),
        Category.UNCLASSIFIED: _ladder("suppress_column"),
    }
    base.update(overrides)
    return base


_MINIMAL_VALIDATION: dict[str, object] = {
    "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
    "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
}


def _policy(
    rules: dict[str, PolicyRule] | None = None,
    *,
    validation: dict[str, object] | None = None,
    subject_id_field: str | None = None,
    **fallback_overrides: PolicyRule,
) -> Policy:
    return Policy(
        version=1,
        domain="test",
        rules=rules or {},
        category_fallback=_fallback(**fallback_overrides),
        validation=validation or _MINIMAL_VALIDATION,  # type: ignore[arg-type]
        subject_id_field=subject_id_field,
    )


# --- real packs sanity ---------------------------------------------------


def test_real_packs_validate_cleanly() -> None:
    """None of the shipped packs use union_group or a non-suppress
    special_category action yet -- validation must be a no-op for all
    three. insurance/hr route a rule to redact_free_text (Phase 4 Step 9)
    and need the real recognizer_set_hash/redaction_benchmarks supplied,
    same as orchestrator.py does at startup; healthcare has neither a
    recognizers.yaml nor a redact_free_text rule, so passing None for
    both there is correct, not a shortcut."""
    from pathlib import Path

    from privacy_engine.classify.taxonomy import load_taxonomy
    from privacy_engine.policy.loader import load_policy
    from privacy_engine.transforms.recognizers import load_recognizers, recognizer_set_hash
    from privacy_engine.transforms.redact import load_redaction_benchmarks

    repo_root = Path(__file__).resolve().parents[2]
    benchmarks_path = repo_root / "tests" / "fixtures" / "redaction_benchmarks.json"
    redaction_benchmarks = load_redaction_benchmarks(benchmarks_path)

    for pack in ("insurance", "hr", "healthcare", "india_customer"):
        taxonomy = load_taxonomy(repo_root / "domains" / pack / "taxonomy.yaml")
        policy = load_policy(repo_root / "domains" / pack / "policy.yaml")
        pack_recognizers = load_recognizers(repo_root / "domains" / pack / "recognizers.yaml")
        validate_policy_against_taxonomy(
            taxonomy,
            policy,
            recognizer_set_hash_value=recognizer_set_hash(pack_recognizers),
            redaction_benchmarks=redaction_benchmarks,
        )  # must not raise


# --- rank totality ---------------------------------------------------------


def test_unranked_action_at_level_0_rejected() -> None:
    policy = _policy(rules={"r1": _ladder("not_a_real_action")})
    with pytest.raises(PolicyError, match="not_a_real_action"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_unranked_action_at_deeper_level_rejected_even_though_unused() -> None:
    policy = _policy(rules={"r1": _ladder("passthrough", "not_a_real_action")})
    with pytest.raises(PolicyError, match="not_a_real_action"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


# --- ladder monotonicity ----------------------------------------------------


def test_monotonic_ladder_accepted() -> None:
    policy = _policy(rules={"r1": _ladder("passthrough", "suppress_column")})
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_non_monotonic_ladder_rejected_naming_the_entry() -> None:
    policy = _policy(rules={"r1": _ladder("suppress_column", "passthrough")})
    with pytest.raises(PolicyError, match="rule:r1"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_one_level_ladder_ending_in_passthrough_accepted() -> None:
    """No 'must end in suppression' requirement -- three shipped packs
    have one-level ladders ending in passthrough."""
    policy = _policy(rules={"r1": _ladder("passthrough")})
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- subject_id_field required iff reversible_encrypt is used (docs/adr/0027) -


def test_reversible_encrypt_without_subject_id_field_rejected() -> None:
    policy = _policy(rules={"r1": _ladder("reversible_encrypt")})
    with pytest.raises(PolicyError, match="subject_id_field"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_reversible_encrypt_at_a_deeper_level_without_subject_id_field_rejected() -> None:
    policy = _policy(rules={"r1": _ladder("passthrough", "reversible_encrypt")})
    with pytest.raises(PolicyError, match="subject_id_field"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_reversible_encrypt_in_category_fallback_without_subject_id_field_rejected() -> None:
    policy = _policy(non_sensitive=_ladder("reversible_encrypt"))
    with pytest.raises(PolicyError, match="subject_id_field"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_reversible_encrypt_with_subject_id_field_accepted() -> None:
    policy = _policy(rules={"r1": _ladder("reversible_encrypt")}, subject_id_field="policy_number")
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_no_reversible_encrypt_without_subject_id_field_accepted() -> None:
    """The common case -- most packs never use reversible_encrypt and
    must not be forced to declare a field for a mechanism they don't
    use."""
    policy = _policy(rules={"r1": _ladder("passthrough")})
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- union tie-freedom -------------------------------------------------------


def test_masked_tie_rejected_even_though_the_full_group_resolves_cleanly() -> None:
    """A rank-0 member and two disagreeing rank-1 members: the full group
    resolves cleanly (rank 0 wins), but the rank-1 bucket still has a
    real, unresolved tie -- a winner-wise check would miss this."""
    taxonomy = _taxonomy(
        [
            _trule("a", Category.SPECIAL_CATEGORY, union_group="g"),
            _trule("b", Category.QUASI_IDENTIFIER, union_group="g"),
            _trule("c", Category.SENSITIVE_ATTRIBUTE, union_group="g"),
        ]
    )
    policy = _policy(
        rules={
            "a": _ladder("suppress_column"),  # rank 0
            "b": _ladder("generalise_date"),  # rank 1
            "c": _ladder("pseudonymise"),  # rank 1, disagrees with b
        }
    )
    with pytest.raises(PolicyError, match="union_group 'g' rank 1"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_union_group_same_rank_different_action_rejected() -> None:
    taxonomy = _taxonomy(
        [
            _trule("a", Category.SPECIAL_CATEGORY, union_group="g"),
            _trule("b", Category.QUASI_IDENTIFIER, union_group="g"),
        ]
    )
    policy = _policy(rules={"a": _ladder("generalise_date"), "b": _ladder("pseudonymise")})
    with pytest.raises(PolicyError, match="disagreeing actions"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_union_group_same_action_different_config_rejected() -> None:
    taxonomy = _taxonomy(
        [
            _trule("a", Category.SPECIAL_CATEGORY, union_group="g"),
            _trule("b", Category.QUASI_IDENTIFIER, union_group="g"),
        ]
    )
    policy = _policy(
        rules={
            "a": _ladder(("generalise_date", {"granularity": "month"})),
            "b": _ladder(("generalise_date", {"granularity": "year"})),
        }
    )
    with pytest.raises(PolicyError, match="different config"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_union_group_same_action_same_config_accepted() -> None:
    """Deliberately no SPECIAL_CATEGORY participant here -- isolates tie-
    freedom from the justification check (§4), which is exercised
    separately below."""
    taxonomy = _taxonomy(
        [
            _trule("a", Category.QUASI_IDENTIFIER, union_group="g"),
            _trule("b", Category.SENSITIVE_ATTRIBUTE, union_group="g"),
        ]
    )
    policy = _policy(
        rules={
            "a": _ladder(("generalise_date", {"granularity": "month"})),
            "b": _ladder(("generalise_date", {"granularity": "month"})),
        }
    )
    validate_policy_against_taxonomy(taxonomy, policy)  # must not raise


# --- special-category justification reachability ----------------------------


def test_justification_required_on_special_category_rule_override() -> None:
    taxonomy = _taxonomy([_trule("cond", Category.SPECIAL_CATEGORY)])
    policy = _policy(rules={"cond": _ladder(("generalise_date", {"granularity": "year"}))})
    with pytest.raises(PolicyError, match="requires a justification"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_justification_present_on_special_category_rule_override_accepted() -> None:
    taxonomy = _taxonomy([_trule("cond", Category.SPECIAL_CATEGORY)])
    rule = PolicyRule(
        levels=[TransformLevel(action="generalise_date", config={"granularity": "year"})],
        justification=_justification(),
    )
    policy = _policy(rules={"cond": rule})
    validate_policy_against_taxonomy(taxonomy, policy)  # must not raise


def test_justification_forbidden_on_suppress_column_special_category_rule() -> None:
    taxonomy = _taxonomy([_trule("cond", Category.SPECIAL_CATEGORY)])
    rule = PolicyRule(
        levels=[TransformLevel(action="suppress_column")], justification=_justification()
    )
    policy = _policy(rules={"cond": rule})
    with pytest.raises(PolicyError, match="never needs one"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_justification_forbidden_on_unrelated_rule() -> None:
    taxonomy = _taxonomy([_trule("email", Category.DIRECT_IDENTIFIER)])
    rule = PolicyRule(
        levels=[TransformLevel(action="pseudonymise")], justification=_justification()
    )
    policy = _policy(rules={"email": rule})
    with pytest.raises(PolicyError, match="not special-category-reachable"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_justification_required_on_non_special_category_union_participant() -> None:
    """The section 0.5 hole: a rule that is NOT itself special_category
    but participates in a union_group with a special_category member is
    still special-category-reachable -- retaining it without suppressing
    is still an Art. 9 decision about the same field."""
    taxonomy = _taxonomy(
        [
            _trule("special", Category.SPECIAL_CATEGORY, union_group="g"),
            _trule("qi", Category.QUASI_IDENTIFIER, union_group="g"),
        ]
    )
    policy = _policy(
        rules={
            "special": PolicyRule(
                levels=[TransformLevel(action="generalise_date")], justification=_justification()
            ),
            "qi": _ladder("generalise_date"),  # same action, no justification
        }
    )
    with pytest.raises(PolicyError, match="requires a justification"):
        validate_policy_against_taxonomy(taxonomy, policy)


def test_justification_not_required_on_generic_category_fallback_reached_via_union() -> None:
    """category_fallback[quasi_identifier] itself is never reachable, even
    when a unioned field falls back to it -- that field's outcome is
    covered by the tie/justified-action-loses checks instead, not by
    requiring the whole pack's generic quasi_identifier default to carry
    an Art. 9 justification."""
    taxonomy = _taxonomy(
        [
            _trule("special", Category.SPECIAL_CATEGORY, union_group="g"),
            _trule("qi", Category.QUASI_IDENTIFIER, union_group="g"),
        ]
    )
    # Both resolve to suppress_column (special via explicit rule, qi via
    # category_fallback) -- no justification needed anywhere, and no tie
    # issue since both agree at rank 0.
    policy = _policy(rules={"special": _ladder("suppress_column")})
    validate_policy_against_taxonomy(taxonomy, policy)  # must not raise


# --- justified-action-loses (section 6.5, worked example) -------------------


def test_justified_action_loses_to_unjustified_winner_rejected() -> None:
    taxonomy = _taxonomy(
        [
            _trule("patient_condition", Category.SPECIAL_CATEGORY, union_group="patient_risk"),
            _trule("patient_condition_qi", Category.QUASI_IDENTIFIER, union_group="patient_risk"),
        ]
    )
    policy = _policy(
        rules={
            "patient_condition": PolicyRule(
                levels=[TransformLevel(action="generalise_date")],  # rank 1
                justification=_justification(),
            ),
            # patient_condition_qi has no override -> falls to
            # category_fallback[quasi_identifier] = suppress_column, rank 0
        }
    )
    with pytest.raises(PolicyError) as exc_info:
        validate_policy_against_taxonomy(taxonomy, policy)
    assert "patient_condition" in str(exc_info.value)
    assert "patient_risk" in str(exc_info.value)


def test_justified_action_winning_is_accepted() -> None:
    """Same shape, but the justified rule is ALSO given the most
    restrictive (winning) action -- no conflict."""
    taxonomy = _taxonomy(
        [
            _trule("patient_condition", Category.SPECIAL_CATEGORY, union_group="patient_risk"),
            _trule("patient_condition_qi", Category.QUASI_IDENTIFIER, union_group="patient_risk"),
        ]
    )
    policy = _policy(
        rules={
            "patient_condition": PolicyRule(
                levels=[TransformLevel(action="suppress_column")],
            ),
            "patient_condition_qi": _ladder("suppress_column"),
        }
    )
    validate_policy_against_taxonomy(taxonomy, policy)  # must not raise


# --- Phase 3: validation.checks weight totality -----------------------------


def test_enabled_check_without_weight_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="k_anonymity"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_disabled_check_without_weight_accepted() -> None:
    policy = _policy(
        validation={
            "checks": {
                "k_anonymity": {"enabled": True, "weight": 1.0},
                "journalist_risk": {"enabled": False},
            },
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- Phase 3: validation.checks weights sum to 1.0 --------------------------


def test_enabled_weights_not_summing_to_one_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {
                "k_anonymity": {"enabled": True, "weight": 0.5},
                "uniqueness": {"enabled": True, "weight": 0.2},
            },
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="sum to 1.0"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_all_checks_disabled_sums_to_zero_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": False}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="sum to 1.0"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_weights_summing_to_one_within_float_tolerance_accepted() -> None:
    """0.1 + 0.2 + 0.3 + 0.4 != 1.0 exactly in binary floating point --
    this is the ONE legitimate use of tolerance in this codebase
    (docs/adr/0018), unlike policy/_canonical.py's config equality."""
    policy = _policy(
        validation={
            "checks": {
                "k_anonymity": {"enabled": True, "weight": 0.1},
                "uniqueness": {"enabled": True, "weight": 0.2},
                "prosecutor_risk": {"enabled": True, "weight": 0.3},
                "marketer_risk": {"enabled": True, "weight": 0.4},
            },
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- Phase 3: validation.thresholds monotonicity ----------------------------


def test_thresholds_strictly_increasing_accepted() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_thresholds_non_monotonic_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.5, "high": 0.25, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="strictly increasing"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_thresholds_equal_values_rejected() -> None:
    """Strictly increasing -- medium == high is not allowed even though
    neither is individually out of [0, 1]."""
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.5, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="strictly increasing"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_threshold_out_of_zero_one_range_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 1.5},
        }
    )
    with pytest.raises(PolicyError, match=r"must be in \[0, 1\]"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


# --- Phase 3: every validation.checks name is a registered check -----------


def test_unregistered_check_name_rejected() -> None:
    policy = _policy(
        validation={
            "checks": {"not_a_real_check": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="not_a_real_check"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_known_check_names_mirror_the_real_registry() -> None:
    """_KNOWN_CHECK_NAMES is a local mirror of validate/registry.py's
    REGISTRY (policy/ must not import validate/ -- see its docstring) --
    this is the cross-check that keeps the mirror honest, the same
    pattern tests/unit/test_policy_resolver.py uses for _ACTION_RANK."""
    from privacy_engine.policy.validator import _KNOWN_CHECK_NAMES
    from privacy_engine.validate.registry import REGISTRY

    assert set(REGISTRY.keys()) == _KNOWN_CHECK_NAMES


# --- Phase 3: validation.population_size coherence (startup-only) ----------


def test_population_size_not_declared_accepted() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_population_size_positive_accepted() -> None:
    policy = _policy(
        validation={
            "population_size": 4_200_000,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_population_size_zero_rejected() -> None:
    policy = _policy(
        validation={
            "population_size": 0,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="population_size"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_population_size_negative_rejected() -> None:
    policy = _policy(
        validation={
            "population_size": -5,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    with pytest.raises(PolicyError, match="population_size"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


# --- Phase 3: category_fallback.unclassified must be suppress_column -------


def test_unclassified_passthrough_rejected() -> None:
    policy = _policy(unclassified=_ladder("passthrough"))
    with pytest.raises(PolicyError, match="unclassified"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_unclassified_suppress_column_accepted() -> None:
    policy = _policy()  # default fallback already routes unclassified -> suppress_column
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- Phase 7: validation.l (l-diversity threshold) coherence ---------------


def test_l_threshold_not_declared_accepted() -> None:
    policy = _policy(
        validation={
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_l_threshold_positive_accepted() -> None:
    policy = _policy(
        validation={
            "l": 3,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }  # type: ignore[dict-item]
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_l_threshold_zero_rejected() -> None:
    policy = _policy(
        validation={
            "l": 0,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }  # type: ignore[dict-item]
    )
    with pytest.raises(PolicyError, match="validation.l"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_l_threshold_negative_rejected() -> None:
    policy = _policy(
        validation={
            "l": -2,
            "checks": {"k_anonymity": {"enabled": True, "weight": 1.0}},
            "thresholds": {"medium": 0.25, "high": 0.5, "critical": 0.75},
        }  # type: ignore[dict-item]
    )
    with pytest.raises(PolicyError, match="validation.l"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


# --- Phase 4: min_redaction_recall bounds -----------------------------------


def test_min_redaction_recall_above_one_rejected() -> None:
    policy = _policy(
        validation={**_MINIMAL_VALIDATION, "min_redaction_recall": 1.5}  # type: ignore[dict-item]
    )
    with pytest.raises(PolicyError, match="min_redaction_recall"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_min_redaction_recall_below_zero_rejected() -> None:
    policy = _policy(
        validation={**_MINIMAL_VALIDATION, "min_redaction_recall": -0.1}  # type: ignore[dict-item]
    )
    with pytest.raises(PolicyError, match="min_redaction_recall"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_min_redaction_recall_per_entity_out_of_range_rejected() -> None:
    policy = _policy(
        validation={
            **_MINIMAL_VALIDATION,
            "min_redaction_recall_per_entity": {"PERSON": 1.2},
        }  # type: ignore[dict-item]
    )
    with pytest.raises(PolicyError, match="min_redaction_recall_per_entity"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_min_redaction_recall_in_range_accepted() -> None:
    policy = _policy(
        validation={
            **_MINIMAL_VALIDATION,
            "min_redaction_recall": 0.9,
            "min_redaction_recall_per_entity": {"PERSON": 0.95},
        }  # type: ignore[dict-item]
    )
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


# --- Phase 4: redact_free_text must be benchmarked --------------------------


def _redaction_benchmark_entry(**overrides: object) -> RedactionBenchmarkEntry:
    base: dict[str, object] = {
        "pack": "test",
        "model_name": DEFAULT_MODEL_NAME,
        "model_version": DEFAULT_MODEL_VERSION,
        "threshold": 0.5,
        "recognizer_set_hash": "deadbeef",
        "overall": {"recall": 0.95, "precision": 0.8},
        "per_entity": {"PERSON": {"recall": 0.9, "precision": 0.85}},
    }
    base.update(overrides)
    return RedactionBenchmarkEntry.model_validate(base)


def test_no_redact_free_text_rule_needs_no_benchmarks_supplied() -> None:
    """A policy with no redact_free_text rule never touches
    recognizer_set_hash_value/redaction_benchmarks -- every pre-Phase-4
    call site in this file (and the real production one before Step 9)
    keeps working with neither supplied."""
    policy = _policy(rules={"r1": _ladder("passthrough")})
    validate_policy_against_taxonomy(_taxonomy([]), policy)  # must not raise


def test_redact_free_text_without_benchmarks_supplied_raises() -> None:
    policy = _policy(rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))})
    with pytest.raises(PolicyError, match="no recognizer_set_hash/redaction_benchmarks"):
        validate_policy_against_taxonomy(_taxonomy([]), policy)


def test_redact_free_text_missing_threshold_raises() -> None:
    policy = _policy(rules={"r1": _ladder(("redact_free_text", {}))})
    with pytest.raises(PolicyError, match="threshold"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[],
        )


def test_redact_free_text_non_numeric_threshold_raises() -> None:
    policy = _policy(rules={"r1": _ladder(("redact_free_text", {"threshold": "high"}))})
    with pytest.raises(PolicyError, match="threshold"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[],
        )


def test_redact_free_text_no_matching_benchmark_entry_raises() -> None:
    policy = _policy(rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))})
    other_entry = _redaction_benchmark_entry(recognizer_set_hash="some-other-hash")
    with pytest.raises(PolicyError, match="no benchmark entry"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[other_entry],
        )


def test_redact_free_text_matching_entry_with_no_floors_declared_passes() -> None:
    policy = _policy(rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))})
    entry = _redaction_benchmark_entry(recognizer_set_hash="deadbeef", overall={"recall": 0.01})
    validate_policy_against_taxonomy(
        _taxonomy([]),
        policy,
        recognizer_set_hash_value="deadbeef",
        redaction_benchmarks=[entry],
    )  # must not raise -- an entry existing is enough when no floor is declared


def test_redact_free_text_overall_recall_below_floor_raises() -> None:
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))},
        validation={**_MINIMAL_VALIDATION, "min_redaction_recall": 0.9},  # type: ignore[dict-item]
    )
    entry = _redaction_benchmark_entry(recognizer_set_hash="deadbeef", overall={"recall": 0.5})
    with pytest.raises(PolicyError, match="min_redaction_recall"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[entry],
        )


def test_redact_free_text_unmeasured_overall_recall_treated_as_below_floor() -> None:
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))},
        validation={**_MINIMAL_VALIDATION, "min_redaction_recall": 0.5},  # type: ignore[dict-item]
    )
    entry = _redaction_benchmark_entry(recognizer_set_hash="deadbeef", overall={"recall": None})
    with pytest.raises(PolicyError, match="unmeasured"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[entry],
        )


def test_redact_free_text_per_entity_recall_below_floor_raises() -> None:
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))},
        validation={
            **_MINIMAL_VALIDATION,
            "min_redaction_recall_per_entity": {"PHONE_NUMBER": 0.9},
        },  # type: ignore[dict-item]
    )
    entry = _redaction_benchmark_entry(
        recognizer_set_hash="deadbeef",
        overall={"recall": 0.95},
        per_entity={"PHONE_NUMBER": {"recall": 0.3}},
    )
    with pytest.raises(PolicyError, match="PHONE_NUMBER"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[entry],
        )


def test_redact_free_text_entity_type_absent_from_benchmark_treated_as_unmeasured() -> None:
    """A floor declared for an entity type the benchmark never reported at
    all (not even a False positive) -- the same fail-closed path as an
    explicit None, not a silent skip."""
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))},
        validation={
            **_MINIMAL_VALIDATION,
            "min_redaction_recall_per_entity": {"CREDIT_CARD": 0.5},
        },  # type: ignore[dict-item]
    )
    entry = _redaction_benchmark_entry(recognizer_set_hash="deadbeef", per_entity={})
    with pytest.raises(PolicyError, match="CREDIT_CARD"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[entry],
        )


def test_redact_free_text_all_floors_met_passes() -> None:
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5}))},
        validation={
            **_MINIMAL_VALIDATION,
            "min_redaction_recall": 0.9,
            "min_redaction_recall_per_entity": {"PERSON": 0.85},
        },  # type: ignore[dict-item]
    )
    entry = _redaction_benchmark_entry(
        recognizer_set_hash="deadbeef",
        overall={"recall": 0.95},
        per_entity={"PERSON": {"recall": 0.9}},
    )
    validate_policy_against_taxonomy(
        _taxonomy([]),
        policy,
        recognizer_set_hash_value="deadbeef",
        redaction_benchmarks=[entry],
    )  # must not raise


def test_redact_free_text_model_name_and_version_default_and_can_be_overridden() -> None:
    """threshold-only config uses DEFAULT_MODEL_NAME/VERSION for the
    lookup -- matching redact.py's own RedactFreeTextTransform.apply()
    defaults exactly, or the lookup key here and the transform's actual
    runtime configuration would silently diverge."""
    policy = _policy(
        rules={"r1": _ladder(("redact_free_text", {"threshold": 0.5, "model_name": "other_model"}))}
    )
    default_model_entry = _redaction_benchmark_entry(recognizer_set_hash="deadbeef")
    with pytest.raises(PolicyError, match="no benchmark entry"):
        validate_policy_against_taxonomy(
            _taxonomy([]),
            policy,
            recognizer_set_hash_value="deadbeef",
            redaction_benchmarks=[
                default_model_entry
            ],  # keyed to DEFAULT_MODEL_NAME, not other_model
        )
