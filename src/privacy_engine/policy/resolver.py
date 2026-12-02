"""Classification -> the TransformLevel to apply, multi-category aware.

Mirrors transforms/resolver.py's shape (pure function, no I/O, no
logging) but replaces its single-category logic entirely -- a field can
now carry more than one classification (classify/matcher.py's
union_group), and this module decides which of the resulting candidate
ladders actually applies. See PHASE_2_PLAN.md section 1.3.
"""

from __future__ import annotations

from privacy_engine.core.errors import PolicyError
from privacy_engine.core.models import Classification
from privacy_engine.policy._canonical import canonical_config
from privacy_engine.policy.schema import Justification, Policy, PolicyRule, TransformLevel

_ACTION_RANK: dict[str, int] = {
    "suppress_column": 0,  # most restrictive
    "pseudonymise": 10,
    "generalise_age": 10,
    "generalise_numeric_band": 10,
    "generalise_structured_code": 10,
    "generalise_date": 10,
    "redact_free_text": 10,  # a precision reduction, not a removal -- like the generalisers
    "reversible_encrypt": 20,  # its own tier -- see the module docstring below
    "passthrough": 30,  # least restrictive
}
"""Engine logic, not domain data -- ranks the registry's own action names,
never a Category. Deliberately no default rank: an action absent from
this table is a config bug the run must not silently paper over (item 5,
PHASE_2_PLAN.md section 1.3) -- see policy/validator.py's rank-totality
check, which catches this at startup rather than at resolve time.

Spaced 0/10/20/30, not 0/1/2/3 (PHASE_5_PLAN.md section 4): re-spaced
when reversible_encrypt's tier was decided, leaving room either side of
every existing rank without renumbering the table again next time.

reversible_encrypt sits in its own tier, between the irreversible  # noqa: claim-reviewed
reductions (10) and cleartext passthrough (30) -- docs/adr/0027: unlike
every rank-10 action, reversible_encrypt does not reduce precision at all
(the ciphertext carries the same entropy as the plaintext, fully
recoverable given Vault access), so it cannot honestly share a tier with
pseudonymise's one-way hash. It is strictly more protective than
passthrough (an authenticated, audit-logged Vault operation stands
between the ciphertext and the value; cleartext has no such gate)."""

_FINAL_DEFAULT = PolicyRule(levels=[TransformLevel(action="suppress_column")])
"""Fail-closed final default (CLAUDE.md rule 5) -- used only if a category
genuinely has no entry in category_fallback, which Policy's own validator
already guards against for every category except PROHIBITED (which never
reaches this function at all -- the orchestrator aborts on it first).
Kept as a defensive fallback, not a case any real config is expected to
hit."""


def resolve_action(
    classification: Classification, policy: Policy, *, level_index: int = 0
) -> tuple[TransformLevel, str, Justification | None]:
    """Resolves every classification this field carries to a candidate
    ladder, then picks the most restrictive resulting action.

    One candidate per matched rule: `policy.rules[rule_id]` if the rule
    has an explicit override, else `policy.category_fallback[category]`
    for that rule's own category (categories/matched_rules are
    index-aligned -- core/models.py's Classification). An unclassified
    field (no matched rules) gets exactly one candidate: its single
    synthesized category's fallback.

    Tie-break order, PHASE_2_PLAN.md section 1.3:
    1. Lowest rank (_ACTION_RANK) wins.
    2. Same rank, different action -> PolicyError, naming both candidates.
    3. Same rank, same action, different config -> PolicyError (config
       equality via canonical_config -- policy/_canonical.py).
    4. Same rank, same action, equal config -> resolved. First candidate
       by sorted provenance string ("category_fallback:<category>" or
       "rule:<rule_id>").
    5. An action absent from _ACTION_RANK -> PolicyError, immediately,
       for whichever candidate hits it first -- never a default rank.

    level_index defaults to 0 -- the only value Phase 2 ever passes; kept
    as a parameter so a future Phase 3 escalation walker can call this
    with an incremented index without a signature change (unchanged from
    transforms/resolver.py's Phase 1 design, docs/adr/0008).

    Returns (winning_level, resolved_by, justification) -- resolved_by
    and justification are written to ColumnOutcome.resolved_by/
    justification for audit (PHASE_2_PLAN.md section 1.3/7.4). policy/
    validator.py's startup checks already guarantee a winning
    justification is never silently overruled by an unjustified sibling
    (the justified-action-loses check), so this function only needs to
    report whichever justification belongs to the actual winner.
    """
    candidates = _candidates(classification, policy)

    resolved: list[tuple[str, TransformLevel, Justification | None]] = []
    for resolved_by, rule in candidates:
        if level_index >= len(rule.levels):
            raise PolicyError(reason=f"level {level_index} not declared for {resolved_by}")
        level = rule.levels[level_index]
        override = rule.field_overrides.get(classification.field_name)
        config = {**level.config, **override} if override else level.config
        resolved.append(
            (resolved_by, TransformLevel(action=level.action, config=config), rule.justification)
        )

    ranked: list[tuple[int, str, TransformLevel, Justification | None]] = []
    for resolved_by, level, justification in resolved:
        rank = _ACTION_RANK.get(level.action)
        if rank is None:
            raise PolicyError(
                reason=(
                    f"action {level.action!r} (resolved via {resolved_by} for field "
                    f"{classification.field_name!r}) has no entry in the rank table"
                )
            )
        ranked.append((rank, resolved_by, level, justification))

    min_rank = min(rank for rank, _, _, _ in ranked)
    winners = [
        (resolved_by, level, justification)
        for rank, resolved_by, level, justification in ranked
        if rank == min_rank
    ]

    if len(winners) == 1:
        resolved_by, level, justification = winners[0]
        return level, resolved_by, justification

    first_action = winners[0][1].action
    if any(level.action != first_action for _, level, _ in winners[1:]):
        names = ", ".join(f"{rb} -> {lv.action}" for rb, lv, _ in winners)
        raise PolicyError(
            reason=(
                f"rank tie with different actions for field "
                f"{classification.field_name!r}: {names}"
            )
        )

    first_config = canonical_config(winners[0][1].config)
    if any(canonical_config(level.config) != first_config for _, level, _ in winners[1:]):
        names = ", ".join(rb for rb, _, _ in winners)
        raise PolicyError(
            reason=(
                f"rank tie with equal action but different config for field "
                f"{classification.field_name!r} among: {names}"
            )
        )

    resolved_by, level, justification = min(winners, key=lambda w: w[0])
    return level, resolved_by, justification


def _candidates(classification: Classification, policy: Policy) -> list[tuple[str, PolicyRule]]:
    if not classification.matched_rules:
        category = classification.categories[0]
        rule = policy.category_fallback.get(category, _FINAL_DEFAULT)
        return [(f"category_fallback:{category.value}", rule)]

    result: list[tuple[str, PolicyRule]] = []
    for rule_id, category in zip(
        classification.matched_rules, classification.categories, strict=True
    ):
        by_rule = policy.rules.get(rule_id)
        if by_rule is not None:
            result.append((f"rule:{rule_id}", by_rule))
        else:
            fallback = policy.category_fallback.get(category, _FINAL_DEFAULT)
            result.append((f"category_fallback:{category.value}", fallback))
    return result
