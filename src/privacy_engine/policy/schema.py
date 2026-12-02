"""The policy schema -- domains/<pack>/policy.yaml's typed, checked shape.

Mirrors transforms/transform_config.py's Phase 1 shape closely: the ladder
(`levels: list[TransformLevel]`, most precise to least precise) is
unchanged (docs/adr/0008) -- Phase 2 relocates and renames the mechanism
around it (PolicyRule replaces RuleTransformConfig, Policy replaces
TransformConfig), it does not redesign the ladder itself.

New in Phase 2: `Justification` (docs/adr/0014) and `Policy.
output_allowlist` (docs/adr/0015).
"""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from privacy_engine.core.models import Category
from privacy_engine.transforms.suppress import SuppressStrategy


class TransformLevel(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: str
    config: dict[str, object] = {}


class Justification(BaseModel):
    """The policy operator's *documented legal rationale* for applying an
    action other than suppression to special-category data.

    This model records a rationale. It does NOT establish legal
    compliance, and nothing in this engine evaluates whether the stated
    basis or condition is legally valid for the processing in question.
    The engine enforces that a justification exists and is structurally
    complete; assessing its legal adequacy is the controller's
    responsibility.

    Two fields, not one, because Art. 9 processing needs both
    independently (ICO: "you must identify both a lawful basis under
    Article 6 and a condition for processing special category data under
    Article 9") -- one generic field would let an operator record half
    the requirement and pass validation. Strings, not enums: the Art. 6
    bases and Art. 9 conditions are UK/EU specific, and CLAUDE.md section 2
    makes locale and jurisdiction inputs, not constants -- a controlled
    vocabulary belongs in a future jurisdiction overlay, not hardcoded
    here. See docs/adr/0014.

    Written verbatim into the run manifest. Must never contain personal
    data -- an operator writing this field is documenting a policy
    decision about a category of data, not describing an individual.
    """

    model_config = ConfigDict(frozen=True)

    article_6_basis: str
    article_9_condition: str
    author: str
    recorded_on: dt.date
    note: str

    @field_validator("article_6_basis", "article_9_condition", "author", "note")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be empty or whitespace-only")
        return v


class PolicyRule(BaseModel):
    """One taxonomy rule id's (or one category fallback's) resolution
    ladder. field_overrides shallow-merges onto levels[0].config for a
    specific output field name -- a taxonomy rule can match multiple
    fields with genuinely different value ranges (e.g. one regex rule
    matching two fields with different numeric domains), and they cannot
    always share one config.

    justification sits here, a sibling of levels, not on an individual
    TransformLevel -- Phase 3's escalation walker moves between levels,
    and a justification attached only to level 0 would silently fail to
    cover a deeper level once escalation semantics exist
    (PHASE_2_PLAN.md section 5.3).
    """

    model_config = ConfigDict(frozen=True)

    levels: list[TransformLevel]
    field_overrides: dict[str, dict[str, object]] = {}
    justification: Justification | None = None

    @field_validator("levels")
    @classmethod
    def _at_least_one_level(cls, v: list[TransformLevel]) -> list[TransformLevel]:
        if not v:
            raise ValueError("levels must declare at least one TransformLevel")
        return v

    @model_validator(mode="after")
    def _no_key_in_pseudonymise_config(self) -> PolicyRule:
        for level in self.levels:
            if level.action == "pseudonymise" and "key" in level.config:
                raise ValueError(
                    "pseudonymise config must never declare 'key' -- keys are "
                    "environment-resolved secrets, never YAML-file-representable"
                )
        return self


class SuppressRareConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    k: int
    quasi_id_rules: list[str]
    strategy: SuppressStrategy = "drop"

    @field_validator("k")
    @classmethod
    def _k_positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("k must be positive")
        return v

    @field_validator("quasi_id_rules")
    @classmethod
    def _quasi_id_rules_not_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("quasi_id_rules must not be empty")
        return v


class ValidationCheckConfig(BaseModel):
    """One entry of validation.checks -- e.g. `k_anonymity: {enabled:
    true, weight: 0.4}`. `weight` is structurally optional here (a
    disabled check's YAML entry may omit it entirely, per
    PHASE_3_PLAN.md section 6.1's own example) -- "weight is required iff
    enabled" is a startup check in policy/validator.py (section 6.3, item
    1), not a schema-level rule, deliberately kept alongside that
    section's other five checks rather than split across two files."""

    model_config = ConfigDict(frozen=True)

    enabled: bool
    weight: float | None = None


class ValidationThresholds(BaseModel):
    """Half-open interval edges: LOW is everything below `medium`
    (PHASE_3_PLAN.md section 6.2) -- there is deliberately no `low` key.
    Monotonicity (medium < high < critical) and the [0, 1] bound are
    policy/validator.py startup checks (section 6.3, item 3), not schema
    validators here, for the same reason as ValidationCheckConfig.weight
    above."""

    model_config = ConfigDict(frozen=True)

    medium: float
    high: float
    critical: float


class ValidationConfig(BaseModel):
    """domains/<pack>/policy.yaml's `validation:` block (PHASE_3_PLAN.md
    section 6.1) -- domain-pack-owned risk-appetite configuration, not
    engine-operational config (config/settings.py already states this
    principle for k/quasi_id_rules/strategy; the same reasoning applies
    here: a healthcare release's risk appetite is not an HR release's,
    and it is not an operator's runtime flag)."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    k: int | None = None
    """k-anonymity threshold for validation, distinct from suppress_rare.k
    -- k_anonymity.py's own resolution order is: this field if declared,
    else policy.suppress_rare.k, else the check returns COULD_NOT_RUN.
    That fallback resolution happens where the check's config dict is
    assembled, not here; this field only records what THIS block itself
    declares."""
    l_threshold: int | None = Field(default=None, alias="l")
    """l-diversity threshold (PHASE_7_PLAN.md section 4, docs/adr/0041).
    YAML key is the bare `l` -- matching k_anonymity's own bare `k`
    convention (the academic notation domain-pack authors expect) -- but
    the Python attribute is `l_threshold`: a bare `l` identifier is
    ruff's own E741 "ambiguous variable name" (too easily misread as `1`
    or `I`), so the alias mechanism keeps the YAML terminology standard
    while the Python side stays lint-clean. Unlike k, there is no
    suppress_rare-style fallback source -- l_threshold is either declared
    here or l_diversity.py's LDiversityCheck returns COULD_NOT_RUN, the
    identical "declared or skipped, never a fabricated default"
    discipline every other optional threshold in this block already
    follows."""
    population_size: int | None = None
    """Enables journalist_risk (docs/adr/0018) when declared. None means
    NOT_CONFIGURED -- the check is skipped and excluded from the
    composite, never a fabricated default."""
    checks: dict[str, ValidationCheckConfig]
    thresholds: ValidationThresholds
    min_redaction_recall: float | None = None
    """Overall recall floor for any rule this pack routes to
    redact_free_text (PHASE_4_PLAN.md section 0.1/6.2). None means no
    overall floor is declared -- min_redaction_recall_per_entity may still
    apply. Checked against the committed benchmark artifact at startup,
    never measured at runtime (no ground truth in production data)."""
    min_redaction_recall_per_entity: dict[str, float] | None = None
    """Per-entity-type recall floors -- a model can sit well above an
    overall floor while badly under-recalling one entity type (section
    0.1's PHONE_NUMBER example). Every declared floor, overall and/or per
    entity, is checked independently; any miss fails closed."""


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: int
    domain: str
    rules: dict[str, PolicyRule]
    category_fallback: dict[Category, PolicyRule]
    suppress_rare: SuppressRareConfig | None = None
    validation: ValidationConfig
    """Required, not optional -- CLAUDE.md section 1 rule 7: "no output
    reaches a sink without a validation verdict attached," once Phase 3
    exists. A pack with no risk appetite declared cannot be gated, so it
    cannot be loaded. Every domain pack's policy.yaml must declare this
    block from Phase 3 onward."""
    output_allowlist: list[str] | None = None
    """Explicit allowlist of output field names for data minimisation. If
    set, any resolved field NOT in this list is forced to suppress_column,
    tracked in the manifest's columns_dropped_by_allowlist (a labelled
    subset of columns_suppressed, not a separate suppression reason) --
    docs/adr/0015. None (the default) means no restriction -- existing
    behavior, every non-suppressed field ships. Declared against
    post-alias canonical names: io/sources/aliasing.py renames columns
    before classification, so this speaks the same vocabulary as
    taxonomy.yaml and this file's own rule ids."""
    subject_id_field: str | None = None
    """The output field name that identifies the data subject for
    reversible_encrypt's per-subject Vault key routing (docs/adr/0027).
    Declared against post-alias canonical names, same convention as
    output_allowlist above. Required iff any rule in this policy resolves
    to reversible_encrypt at any level -- enforced by policy/validator.py's
    _check_subject_id_field_required_for_reversible_encrypt, not here:
    whether a given ladder resolves to reversible_encrypt depends on
    every level across rules AND category_fallback, which is exactly the
    cross-cutting shape validate_policy_against_taxonomy's other checks
    already have and a single-field validator here would have to
    reimplement. None (the default) means this pack uses no
    reversible_encrypt rule; orchestrator.py never resolves a real column
    name from it in that case."""

    @field_validator("category_fallback")
    @classmethod
    def _covers_every_resolvable_category(
        cls, v: dict[Category, PolicyRule]
    ) -> dict[Category, PolicyRule]:
        """Category.PROHIBITED is excluded from this completeness check --
        a prohibited classification never reaches action resolution, since
        the orchestrator aborts on it immediately after classification
        (core/errors.py's ProhibitedFieldError), before any transform
        routing happens. Category.SPECIAL_CATEGORY IS required, like every
        other resolvable category -- no special-casing needed here, it
        falls out of iterating set(Category)."""
        missing = set(Category) - {Category.PROHIBITED} - set(v)
        if missing:
            raise ValueError(f"category_fallback missing: {sorted(m.value for m in missing)}")
        return v
