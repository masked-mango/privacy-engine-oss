"""validate_policy_against_taxonomy(taxonomy, policy) -- the codebase's
first cross-file startup check. Every prior validator (classify/taxonomy.py,
policy/schema.py) validates one file against its own schema; this one
needs both files together, since "does this rule's category require a
justification" and "do a union_group's participants agree" are questions
a single file can't answer alone.

Each of the four Phase 2 checks below declares its own ladder scope in
its own docstring -- there is no blanket answer (PHASE_2_PLAN.md section
6.3). Phase 3 adds six more, for policy.yaml's validation: block
(PHASE_3_PLAN.md section 6.3).
"""

from __future__ import annotations

from privacy_engine.classify.taxonomy import Taxonomy, TaxonomyRule
from privacy_engine.core.errors import PolicyError
from privacy_engine.core.models import Category
from privacy_engine.policy._canonical import canonical_config
from privacy_engine.policy.resolver import _ACTION_RANK, _FINAL_DEFAULT
from privacy_engine.policy.schema import Justification, Policy, PolicyRule, TransformLevel
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    RedactionBenchmarkEntry,
    RedactionMetrics,
)

_Candidate = tuple[str, str, TransformLevel, "Justification | None"]
"""(taxonomy_rule_id, resolved_by, level_0, justification)."""

_KNOWN_CHECK_NAMES = frozenset(
    {
        "k_anonymity",
        "uniqueness",
        "prosecutor_risk",
        "marketer_risk",
        "journalist_risk",
        "l_diversity",
    }
)
"""Mirrors validate/registry.py's REGISTRY keys as a literal, exactly the
way _ACTION_RANK above mirrors transforms/registry.py's action names --
policy/ never imports validate/ at runtime (validate/ sits AFTER policy/
in CLAUDE.md section 5's layering: core, config, io, classify, policy,
transforms, validate), so this is engine-logic data owned here, kept
honest by tests/unit/test_policy_validator.py asserting it equals
validate.registry.REGISTRY.keys() exactly -- the same pattern
tests/unit/test_policy_resolver.py already uses for _ACTION_RANK."""

_WEIGHT_SUM_TOLERANCE = 1e-9
"""The one legitimate use of float tolerance in this codebase -- applied
to the SUM of several independently hand-typed decimal weights (0.1, 0.3,
... are not exact in binary), never to a per-value comparison between two
things that are each supposed to be exact. docs/adr/0018 states why this
does not contradict policy/_canonical.py's rejection of float tolerance
for config equality."""


def validate_policy_against_taxonomy(
    taxonomy: Taxonomy,
    policy: Policy,
    *,
    recognizer_set_hash_value: str | None = None,
    redaction_benchmarks: list[RedactionBenchmarkEntry] | None = None,
) -> None:
    """recognizer_set_hash_value/redaction_benchmarks are keyword-only and
    default to None so every pre-Phase-4 call site (this codebase has
    dozens across tests/unit/test_policy_validator.py alone) keeps working
    unchanged -- they are only consulted at all if the policy actually
    routes a rule to redact_free_text (_check_redaction_recall_benchmarked
    below), and a pack that does so without supplying them gets a
    PolicyError naming exactly that, rather than a silently skipped
    check."""
    _check_rank_totality(policy)
    _check_ladder_monotonicity(policy)
    _check_subject_id_field_required_for_reversible_encrypt(policy)
    groups = _union_groups(taxonomy)
    _check_union_tie_freedom(groups, policy)
    _check_special_category_justification(taxonomy, groups, policy)
    _check_validation_weight_totality(policy)
    _check_validation_weights_sum_to_one(policy)
    _check_validation_threshold_monotonicity(policy)
    _check_validation_checks_are_registered(policy)
    _check_validation_population_size_coherent(policy)
    _check_validation_l_diversity_coherent(policy)
    _check_unclassified_is_suppress_column(policy)
    _check_redaction_recall_bounds(policy)
    _check_redaction_recall_benchmarked(
        policy,
        recognizer_set_hash_value=recognizer_set_hash_value,
        redaction_benchmarks=redaction_benchmarks,
    )


def _all_ladders(policy: Policy) -> list[tuple[str, PolicyRule]]:
    ladders = [(f"rule:{rule_id}", rule) for rule_id, rule in policy.rules.items()]
    ladders += [
        (f"category_fallback:{category.value}", rule)
        for category, rule in policy.category_fallback.items()
    ]
    return ladders


def _check_rank_totality(policy: Policy) -> None:
    """ALL levels of every ladder. Cheap, and a Phase 3 escalation into an
    unranked action would otherwise fail at escalation time on real data
    rather than at startup."""
    for label, rule in _all_ladders(policy):
        for i, level in enumerate(rule.levels):
            if level.action not in _ACTION_RANK:
                raise PolicyError(
                    reason=f"{label} level {i}: action {level.action!r} has no rank-table entry"
                )


def _check_ladder_monotonicity(policy: Policy) -> None:
    """ALL levels of every ladder. A ladder moves from less restrictive
    toward more restrictive actions as its level index increases --
    rank(levels[i]) >= rank(levels[i+1]) for every adjacent pair. NOT
    required to end in suppress_column -- that would break several shipped
    packs' one-level ladders that end in passthrough as an explicit
    retention decision, to enforce a convention nothing depends on."""
    for label, rule in _all_ladders(policy):
        for i in range(len(rule.levels) - 1):
            rank_i = _ACTION_RANK.get(rule.levels[i].action)
            rank_next = _ACTION_RANK.get(rule.levels[i + 1].action)
            if rank_i is None or rank_next is None:
                continue  # already reported by rank totality
            if rank_i < rank_next:
                raise PolicyError(
                    reason=(
                        f"{label}: ladder is not monotonic -- level {i} "
                        f"({rule.levels[i].action!r}, rank {rank_i}) is less restrictive "
                        f"than level {i + 1} ({rule.levels[i + 1].action!r}, rank {rank_next})"
                    )
                )


def policy_uses_action(policy: Policy, action: str) -> bool:
    """True iff ANY level of ANY ladder (rules or category_fallback)
    resolves to `action` -- the same "does this pack use X at all" test
    _check_redaction_recall_benchmarked already needs for redact_free_text
    and _check_subject_id_field_required_for_reversible_encrypt needs for
    reversible_encrypt, exposed once so orchestrator.py can ask the exact
    same question at startup (whether to resolve a Vault client at all)
    without re-walking the ladders with slightly different logic."""
    return any(level.action == action for _, rule in _all_ladders(policy) for level in rule.levels)


def _check_subject_id_field_required_for_reversible_encrypt(policy: Policy) -> None:
    """ALL levels of every ladder (docs/adr/0027). reversible_encrypt
    routes each row to a per-subject Vault key by looking up
    policy.subject_id_field's raw value -- a pack that resolves anything
    to reversible_encrypt without declaring which field plays that role
    has no way to route at all, and that must fail at startup, not at the
    first row orchestrator.py tries to transform. Symmetric with
    _check_redaction_recall_benchmarked's structure: one action name
    gates a cross-cutting requirement declared elsewhere in the same
    Policy."""
    if policy_uses_action(policy, "reversible_encrypt") and policy.subject_id_field is None:
        raise PolicyError(
            reason=(
                "policy routes at least one rule to reversible_encrypt but declares no "
                "subject_id_field -- reversible_encrypt cannot route a row to a Vault key "
                "without knowing which field identifies the subject"
            )
        )


def _union_groups(taxonomy: Taxonomy) -> dict[str, list[TaxonomyRule]]:
    groups: dict[str, list[TaxonomyRule]] = {}
    for rule in taxonomy.rules:
        if rule.union_group is not None:
            groups.setdefault(rule.union_group, []).append(rule)
    return groups


def _resolve_level0_candidates(
    participants: list[TaxonomyRule], policy: Policy
) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    for trule in participants:
        policy_rule = policy.rules.get(trule.id)
        if policy_rule is not None:
            resolved_by = f"rule:{trule.id}"
        else:
            policy_rule = policy.category_fallback.get(trule.category, _FINAL_DEFAULT)
            resolved_by = f"category_fallback:{trule.category.value}"
        if not policy_rule.levels:
            continue  # schema requires >=1 level; defensive only
        candidates.append((trule.id, resolved_by, policy_rule.levels[0], policy_rule.justification))
    return candidates


def _check_union_tie_freedom(groups: dict[str, list[TaxonomyRule]], policy: Policy) -> None:
    """LEVEL 0 ONLY, deliberately -- extending this to deeper levels
    requires knowing what escalation means for a union (does the winner
    escalate its own ladder, or do all candidates escalate and
    re-resolve?), a Phase 3 design decision CLAUDE.md section 6 says not
    to invent now. Bucket-wise, not winner-wise (PHASE_2_PLAN.md section
    0.2): a rank-0 member masks ties among rank-1 members from a
    winner-only check, so every rank bucket is checked independently,
    even the ones that don't ultimately win."""
    for group_name, participants in groups.items():
        candidates = _resolve_level0_candidates(participants, policy)
        buckets: dict[int, list[_Candidate]] = {}
        for rule_id, resolved_by, level, justification in candidates:
            rank = _ACTION_RANK.get(level.action)
            if rank is None:
                continue  # already reported by rank totality
            buckets.setdefault(rank, []).append((rule_id, resolved_by, level, justification))

        for rank, members in buckets.items():
            if len(members) < 2:
                continue
            first_action = members[0][2].action
            if any(m[2].action != first_action for m in members[1:]):
                names = ", ".join(f"{rid} ({rb} -> {lv.action})" for rid, rb, lv, _ in members)
                raise PolicyError(
                    reason=(
                        f"union_group {group_name!r} rank {rank}: "
                        f"disagreeing actions among {names}"
                    )
                )
            first_config = canonical_config(members[0][2].config)
            if any(canonical_config(m[2].config) != first_config for m in members[1:]):
                names = ", ".join(rid for rid, _, _, _ in members)
                raise PolicyError(
                    reason=(
                        f"union_group {group_name!r} rank {rank}: same action but "
                        f"different config among {names}"
                    )
                )


def _check_justification_required_or_forbidden(
    label: str, rule: PolicyRule, *, reachable: bool
) -> None:
    action = rule.levels[0].action
    has_justification = rule.justification is not None
    if reachable and action != "suppress_column":
        if not has_justification:
            raise PolicyError(
                reason=(
                    f"{label}: special-category-reachable with action {action!r} "
                    "requires a justification"
                )
            )
    elif has_justification:
        detail = (
            "suppress_column never needs one" if reachable else "not special-category-reachable"
        )
        raise PolicyError(reason=f"{label}: justification present but not required ({detail})")


def _check_special_category_justification(
    taxonomy: Taxonomy, groups: dict[str, list[TaxonomyRule]], policy: Policy
) -> None:
    """LEVEL 0 ONLY, sound because of ladder monotonicity: if levels[0] is
    suppress_column (rank 0), monotonicity means every deeper level is
    also rank 0, so no deeper level can introduce a non-suppress action
    needing an unwritten justification.

    A policy entry is special-category-reachable iff (PHASE_2_PLAN.md
    section 5.3): it is category_fallback[SPECIAL_CATEGORY]; or it is
    rules[R] where taxonomy rule R has category == SPECIAL_CATEGORY; or
    it is rules[R] where R participates in a union_group that has at
    least one SPECIAL_CATEGORY member. Generic category fallbacks other
    than SPECIAL_CATEGORY are NEVER reachable, even when a union
    participant falls back to one -- that case is covered by the
    justified-action-loses check below instead.

    Required iff reachable and levels[0].action != suppress_column.
    Forbidden otherwise (both on non-reachable entries and on reachable
    suppress_column entries) -- an unnecessary justification would imply
    a decision nobody made.
    """
    special_category_groups = {
        name
        for name, participants in groups.items()
        if any(r.category == Category.SPECIAL_CATEGORY for r in participants)
    }

    sc_fallback = policy.category_fallback.get(Category.SPECIAL_CATEGORY)
    if sc_fallback is not None:
        _check_justification_required_or_forbidden(
            f"category_fallback:{Category.SPECIAL_CATEGORY.value}", sc_fallback, reachable=True
        )

    rule_id_to_taxonomy_rule = {r.id: r for r in taxonomy.rules}
    for rule_id, policy_rule in policy.rules.items():
        taxonomy_rule = rule_id_to_taxonomy_rule.get(rule_id)
        reachable = taxonomy_rule is not None and (
            taxonomy_rule.category == Category.SPECIAL_CATEGORY
            or (
                taxonomy_rule.union_group is not None
                and taxonomy_rule.union_group in special_category_groups
            )
        )
        _check_justification_required_or_forbidden(
            f"rule:{rule_id}", policy_rule, reachable=reachable
        )

    for category, policy_rule in policy.category_fallback.items():
        if category == Category.SPECIAL_CATEGORY:
            continue
        _check_justification_required_or_forbidden(
            f"category_fallback:{category.value}", policy_rule, reachable=False
        )

    # Justified-action-loses (section 6.5, worked example): scoped to
    # union_groups with a special_category member -- that's the only
    # place multiple candidates compete for the same field, so it's the
    # only place a justified decision could be silently overruled.
    for group_name in special_category_groups:
        candidates = _resolve_level0_candidates(groups[group_name], policy)
        ranked = [
            (rank, rid, resolved_by, level, justification)
            for rid, resolved_by, level, justification in candidates
            for rank in (_ACTION_RANK.get(level.action),)
            if rank is not None
        ]
        if not ranked:
            continue
        min_rank = min(r[0] for r in ranked)
        winners = [c for c in ranked if c[0] == min_rank]
        if any(c[4] is not None for c in winners):
            continue  # the winning outcome IS justified (or needs no justification)
        losers_with_justification = [c for c in ranked if c[0] != min_rank and c[4] is not None]
        if losers_with_justification:
            names = ", ".join(c[1] for c in losers_with_justification)
            raise PolicyError(
                reason=(
                    f"union_group {group_name!r}: justified rule(s) {names} lose to "
                    f"unjustified winner {winners[0][2]!r} -- a documented Art. 6/9 "
                    "decision would be silently overruled"
                )
            )


def _check_validation_weight_totality(policy: Policy) -> None:
    """Every validation.checks entry with enabled: true declares a
    weight -- the CLAUDE.md section 8 weights[k] KeyError guard, moved to
    startup. Direct analogue of _check_rank_totality above."""
    for name, cfg in policy.validation.checks.items():
        if cfg.enabled and cfg.weight is None:
            raise PolicyError(reason=f"validation.checks.{name}: enabled but declares no weight")


def _check_validation_weights_sum_to_one(policy: Policy) -> None:
    """Enabled checks' weights must sum to 1.0, within _WEIGHT_SUM_TOLERANCE.
    Runs after weight totality, so every enabled entry's weight is
    already known non-None here. An all-disabled validation block sums
    to 0.0 and is correctly rejected by this same check -- no separate
    "at least one check enabled" rule is needed."""
    total = 0.0
    for _, cfg in policy.validation.checks.items():
        if cfg.enabled:
            # guaranteed by _check_validation_weight_totality  # noqa: claim-reviewed
            assert cfg.weight is not None
            total += cfg.weight
    if abs(total - 1.0) > _WEIGHT_SUM_TOLERANCE:
        raise PolicyError(
            reason=f"validation.checks: enabled weights sum to {total}, must sum to 1.0"
        )


def _check_validation_threshold_monotonicity(policy: Policy) -> None:
    """medium < high < critical, all in [0, 1] -- the same class of check
    as _check_ladder_monotonicity above, preventing the same failure: a
    silently inverted scale."""
    t = policy.validation.thresholds
    for name, value in (("medium", t.medium), ("high", t.high), ("critical", t.critical)):
        if not (0.0 <= value <= 1.0):
            raise PolicyError(reason=f"validation.thresholds.{name}={value} must be in [0, 1]")
    if not (t.medium < t.high < t.critical):
        raise PolicyError(
            reason=(
                "validation.thresholds must be strictly increasing: "
                f"medium={t.medium}, high={t.high}, critical={t.critical}"
            )
        )


def _check_validation_checks_are_registered(policy: Policy) -> None:
    """Every name in validation.checks (enabled or not) must be a real
    check -- see _KNOWN_CHECK_NAMES above for why this compares against a
    local mirror rather than importing validate/registry.py directly."""
    for name in policy.validation.checks:
        if name not in _KNOWN_CHECK_NAMES:
            raise PolicyError(reason=f"validation.checks.{name}: not a registered check")


def _check_validation_population_size_coherent(policy: Policy) -> None:
    """Startup-only coherence: population_size, if declared, must be
    positive. The OTHER incoherence condition PHASE_3_PLAN.md section 5.3
    names -- smaller than the released row count -- can only be known
    once real data exists, and is checked there instead
    (validate/journalist_risk.py's own COULD_NOT_RUN path); it cannot be
    duplicated here, not merely left out for convenience."""
    population_size = policy.validation.population_size
    if population_size is not None and population_size <= 0:
        raise PolicyError(reason=f"validation.population_size={population_size} must be positive")


def _check_validation_l_diversity_coherent(policy: Policy) -> None:
    """Startup-only coherence: l (validation.l_threshold, YAML key `l`),
    if declared, must be positive -- the same bar SuppressRareConfig.k
    already enforces for k-anonymity's own threshold. Mirrors
    _check_validation_population_size_coherent's exact shape and the
    exact reason it stops there: whether a group's actual diversity ever
    reaches this threshold can only be known once real data exists, and
    is checked there instead (validate/l_diversity.py's own violating-
    group measurement), not duplicated here."""
    l_threshold = policy.validation.l_threshold
    if l_threshold is not None and l_threshold <= 0:
        raise PolicyError(reason=f"validation.l={l_threshold} must be positive")


def _check_unclassified_is_suppress_column(policy: Policy) -> None:
    """PHASE_3_PLAN.md section 4.2: the quasi-identifier set every check
    measures comes from classification provenance, never inference
    (section 4.1) -- a column reaching the output while still
    UNCLASSIFIED would be invisible to every check regardless of how
    identifying it actually is. CLAUDE.md section 1 rule 5 already
    requires "unknown or unmatched classification => suppress" in prose;
    this makes it mechanical rather than conventional (CLAUDE.md section
    2: "enforce this mechanically, not by review")."""
    # schema guarantees this key exists  # noqa: claim-reviewed
    rule = policy.category_fallback[Category.UNCLASSIFIED]
    action = rule.levels[0].action
    if action != "suppress_column":
        raise PolicyError(
            reason=(
                f"category_fallback:{Category.UNCLASSIFIED.value} must resolve to "
                f"suppress_column, got {action!r} -- an unclassified column reaching "
                "the output would be unmeasured by every validation check"
            )
        )


def _check_redaction_recall_bounds(policy: Policy) -> None:
    """Same class of check as _check_validation_threshold_monotonicity:
    a declared recall floor outside [0, 1] is a config authoring mistake
    (a percentage typed as 95 instead of 0.95), caught at startup rather
    than silently comparing against an unreachable bound at runtime."""
    overall = policy.validation.min_redaction_recall
    if overall is not None and not (0.0 <= overall <= 1.0):
        raise PolicyError(reason=f"validation.min_redaction_recall={overall} must be in [0, 1]")

    per_entity = policy.validation.min_redaction_recall_per_entity or {}
    for entity_type, floor in per_entity.items():
        if not (0.0 <= floor <= 1.0):
            raise PolicyError(
                reason=(
                    f"validation.min_redaction_recall_per_entity.{entity_type}={floor} "
                    "must be in [0, 1]"
                )
            )


def find_benchmark_entry(
    benchmarks: list[RedactionBenchmarkEntry],
    *,
    model_name: str,
    model_version: str,
    threshold: float,
    recognizer_set_hash_value: str,
) -> RedactionBenchmarkEntry | None:
    """Public (not prefixed `_`) -- orchestrator.py reuses this exact
    lookup to populate RunManifest.redaction_benchmarks_consulted after
    _check_redaction_recall_benchmarked has already confirmed a matching
    entry exists, so the manifest's audit record and the startup check's
    pass/fail decision can never compute the lookup two different ways."""
    for entry in benchmarks:
        if (
            entry.model_name == model_name
            and entry.model_version == model_version
            and entry.threshold == threshold
            and entry.recognizer_set_hash == recognizer_set_hash_value
        ):
            return entry
    return None


def _check_redaction_recall_benchmarked(
    policy: Policy,
    *,
    recognizer_set_hash_value: str | None,
    redaction_benchmarks: list[RedactionBenchmarkEntry] | None,
) -> None:
    """PHASE_4_PLAN.md section 0.1/6.2: recall cannot be measured at
    runtime (no ground truth in production), so any rule whose level
    resolves to redact_free_text must have a matching, sufficiently-
    recalling entry in the committed benchmark artifact -- an
    unbenchmarked or under-recalling configuration may not release text.
    ALL levels of every ladder, matching _check_rank_totality's pattern --
    no escalation mechanism exists yet (resolver.py's level_index is
    always 0 today per its own docstring), but this stays correct if one
    is added later without needing to be revisited.

    Fails closed on every distinct way a lookup or a floor can fail: a
    non-numeric/missing threshold, no matching benchmark entry, an
    unmeasured (None) recall against a declared floor, or a measured
    recall below a declared floor -- each raises PolicyError naming
    exactly what failed, never a silently skipped check.
    """
    redact_free_text_levels = [
        (label, i, level)
        for label, rule in _all_ladders(policy)
        for i, level in enumerate(rule.levels)
        if level.action == "redact_free_text"
    ]
    if not redact_free_text_levels:
        return

    if recognizer_set_hash_value is None or redaction_benchmarks is None:
        raise PolicyError(
            reason=(
                "policy routes at least one rule to redact_free_text but no "
                "recognizer_set_hash/redaction_benchmarks were supplied for the "
                "min_redaction_recall startup check"
            )
        )

    overall_floor = policy.validation.min_redaction_recall
    per_entity_floors = policy.validation.min_redaction_recall_per_entity or {}

    for label, level_index, level in redact_free_text_levels:
        qualified_label = f"{label} level {level_index}"

        threshold_raw = level.config.get("threshold")
        if not isinstance(threshold_raw, int | float):
            raise PolicyError(
                reason=(
                    f"{qualified_label}: redact_free_text requires a numeric "
                    "'threshold' in config"
                )
            )
        threshold = float(threshold_raw)

        model_name_raw = level.config.get("model_name", DEFAULT_MODEL_NAME)
        model_version_raw = level.config.get("model_version", DEFAULT_MODEL_VERSION)
        if not isinstance(model_name_raw, str) or not isinstance(model_version_raw, str):
            raise PolicyError(
                reason=(
                    f"{qualified_label}: redact_free_text config 'model_name'/'model_version' "
                    "must be strings"
                )
            )

        entry = find_benchmark_entry(
            redaction_benchmarks,
            model_name=model_name_raw,
            model_version=model_version_raw,
            threshold=threshold,
            recognizer_set_hash_value=recognizer_set_hash_value,
        )
        if entry is None:
            raise PolicyError(
                reason=(
                    f"{qualified_label}: no benchmark entry for model={model_name_raw!r} "
                    f"version={model_version_raw!r} threshold={threshold} "
                    f"recognizer_set_hash={recognizer_set_hash_value!r} -- an unbenchmarked "
                    "configuration may not release free text"
                )
            )

        if overall_floor is not None:
            recall = entry.overall.recall
            if recall is None or recall < overall_floor:
                raise PolicyError(
                    reason=(
                        f"{qualified_label}: overall redaction recall "
                        f"({'unmeasured' if recall is None else recall}) below "
                        f"min_redaction_recall floor {overall_floor}"
                    )
                )

        for entity_type, entity_floor in per_entity_floors.items():
            recall = entry.per_entity.get(entity_type, RedactionMetrics()).recall
            if recall is None or recall < entity_floor:
                raise PolicyError(
                    reason=(
                        f"{qualified_label}: redaction recall for entity type {entity_type!r} "
                        f"({'unmeasured' if recall is None else recall}) below "
                        f"min_redaction_recall_per_entity floor {entity_floor}"
                    )
                )
