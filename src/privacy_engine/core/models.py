"""The canonical, domain-agnostic data model.

No name, pattern, or threshold in this module may reference a specific
domain (insurance, HR, healthcare, ...). Domain knowledge lives entirely in
YAML packs under domains/ -- see CLAUDE.md section 2.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator


class Category(str, Enum):
    """Taxonomy vocabulary. A pure classification label -- fail-closed
    *policy* (what to do about a category) lives in treated_as_sensitive(),
    not in this enum."""

    DIRECT_IDENTIFIER = "direct_identifier"
    QUASI_IDENTIFIER = "quasi_identifier"
    SENSITIVE_ATTRIBUTE = "sensitive_attribute"
    FREE_TEXT = "free_text"
    NON_SENSITIVE = "non_sensitive"
    UNCLASSIFIED = "unclassified"
    PROHIBITED = "prohibited"
    """A field that must never be stored at all (e.g. a card CVV under
    PCI-DSS). Not routed like the other categories: the orchestrator aborts
    the run the moment one is classified, before any transform resolution
    or data read -- see core/errors.py's ProhibitedFieldError and
    docs/adr/0012. A prohibited field reaching the transform layer means
    something upstream is already broken; hashing or banding it would hide
    that, not fix it."""
    SPECIAL_CATEGORY = "special_category"
    """GDPR Art. 9 special-category data: race/ethnic origin, political
    opinions, religious/philosophical beliefs, trade-union membership,
    genetic data, biometric data processed to uniquely identify a person,
    health data, sex life, sexual orientation -- the complete list, see
    docs/adr/0014. Default policy action is suppress, the same posture as
    an unclassified field, but tracked as its own category (not folded
    into sensitive_attribute) so a policy can require a written
    justification before overriding that default -- CLAUDE.md section 9.
    Criminal-offence data (GDPR Art. 10) is deliberately NOT
    special-category data and must never be classified here."""


def treated_as_sensitive(category: Category) -> bool:
    """Fail-closed policy helper (CLAUDE.md rule 5).

    Everything except NON_SENSITIVE -- including UNCLASSIFIED -- is treated
    as sensitive downstream. One named, testable place; never a literal
    category comparison scattered around callers.
    """
    return category != Category.NON_SENSITIVE


class FieldDType(str, Enum):
    """Engine-level dtype vocabulary, independent of any I/O library's
    internal type system, so core/ never imports a format library's types
    directly (keeps core format-agnostic, CLAUDE.md section 3)."""

    STRING = "string"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"
    DATE = "date"
    DATETIME = "datetime"
    UNKNOWN = "unknown"


class Field(BaseModel):
    """Schema-level metadata about one column. Never holds a cell value --
    Phase 0 classifies columns, not row data."""

    model_config = ConfigDict(frozen=True)

    name: str
    dtype: FieldDType
    nullable: bool = True
    position: int  # ordinal index in source, for stable/sorted reporting (CLAUDE.md section 4)


class Classification(BaseModel):
    """The output of classifying one Field against a taxonomy.

    A field may match more than one taxonomy rule with different
    categories (CLAUDE.md section 9: `payment_history` is both a
    sensitive_attribute and a quasi_identifier) -- `categories` holds every
    category assigned, not a single winner. Deciding what to DO when a
    field carries several categories is a policy-resolution concern
    (policy/resolver.py once it exists), not a classification concern; this
    model only records what matched.

    matched_patterns holds the taxonomy rules' CONFIGURED patterns (e.g.
    the literal regex string "^(field_a|field_b)$"), never the matched
    substring -- the classifier only ever operates on field names, and
    field_name is already sufficient for auditability, so no separate
    "matched literal" concept exists. matched_patterns is therefore derived
    ONLY from the taxonomy YAML and the schema-level field name; it must
    NEVER contain a row or cell value. This model must not be reused for
    any value-level classification without re-auditing this field --
    CLAUDE.md rule 1 makes that reuse a real leakage risk, not a style nit.
    """

    model_config = ConfigDict(frozen=True)

    field_name: str
    categories: list[Category]
    """Every category assigned by a matched taxonomy rule -- never empty;
    UNCLASSIFIED is represented as categories=[Category.UNCLASSIFIED].
    Index-aligned with matched_rules and matched_patterns: categories[i]
    is the category matched_rules[i] assigned. NOT independently sorted
    or deduplicated -- policy/resolver.py's per-rule candidate resolution
    (PHASE_2_PLAN.md section 6.3: "policy.rules[r.id] if present else
    policy.category_fallback[r.category]") needs this positional
    correspondence to know which category a given matched rule fell back
    on. This list is duplicate-free in practice, without needing to
    enforce it here, because classify/matcher.py's find_best_matches
    already guarantees at most one rule per distinct category."""  # noqa: claim-reviewed
    matched_rules: list[str]
    """Taxonomy rule ids that matched, index-aligned with categories and
    matched_patterns. Empty when unclassified -- UNCLASSIFIED is a
    synthesized fallback, not tied to any real rule id, so categories
    still has its one synthesized entry while this is empty."""
    matched_patterns: list[str]
    """Taxonomy rules' configured patterns, index-aligned with
    matched_rules and categories."""
    domain_pack: str
    confidence: float = 1.0
    """NOT a probabilistic/statistical confidence score. Phase 0's matcher is
    a deterministic exact/regex/substring match, not a calibrated
    classifier: 1.0 means "a taxonomy rule matched," 0.0 means UNCLASSIFIED.
    This is an implementation-level match indicator, kept as a field now so
    a future probabilistic classifier does not require a schema change --
    but it must define its own documented semantics for intermediate
    values when that happens. No Phase 0 code treats a value between 0 and
    1 as meaningful, because none is ever produced."""

    @field_validator("categories")
    @classmethod
    def _categories_not_empty(cls, v: list[Category]) -> list[Category]:
        if not v:
            raise ValueError("categories must not be empty")
        return v

    @model_validator(mode="after")
    def _plural_fields_aligned(self) -> Classification:
        """categories/matched_rules/matched_patterns are a three-way
        index-aligned triple -- EXCEPT the synthesized UNCLASSIFIED case,
        where categories has one entry (Category.UNCLASSIFIED) but the
        other two are legitimately empty (not tied to any real rule)."""
        if self.categories == [Category.UNCLASSIFIED] and not self.matched_rules:
            if self.matched_patterns:
                raise ValueError(
                    "matched_patterns must be empty when categories is the "
                    "synthesized UNCLASSIFIED fallback"
                )
            return self
        if not (len(self.categories) == len(self.matched_rules) == len(self.matched_patterns)):
            raise ValueError(
                "categories, matched_rules, and matched_patterns must be the same "
                "length (unless this is the synthesized UNCLASSIFIED case)"
            )
        return self


class CheckStatus(str, Enum):
    """A Check's outcome kind (core/types.py's Check protocol). Three
    states, deliberately not collapsed to two -- see CheckResult's
    docstring for why COULD_NOT_RUN and NOT_CONFIGURED must never share a
    meaning even though both mean "no score.\" """

    OK = "ok"
    COULD_NOT_RUN = "could_not_run"
    NOT_CONFIGURED = "not_configured"


class EstimatorNote(BaseModel):
    """Travels with a CheckResult whenever its score is modelled rather
    than measured directly from the released data (e.g. journalist risk's
    population-frequency estimate, PHASE_3_PLAN.md section 5.3.1).

    A modelled figure reported without its model is indistinguishable
    from a measured one -- this is a typed field specifically so the
    assumptions cannot be quietly dropped in a refactor the way a
    free-text note in an untyped dict could be. `CheckResult.estimator is
    None` is itself the reader-facing signal that a score came directly
    from the data with no model in between.
    """

    model_config = ConfigDict(frozen=True)

    estimator: str
    """Short identifier for the estimation method, e.g.
    "uniform_sampling_fraction" -- not free text; stable enough to grep
    for across manifests."""
    assumptions: list[str]
    """Human-readable statements of what the estimate assumes, printed
    verbatim next to the number in both the JSON report and the readable
    CLI summary -- never empty when an estimator is present."""
    parameters: dict[str, float | int]
    """The estimator's own inputs (e.g. population_size, sampling_fraction)
    -- never a value combination or row-level data, same constraint as
    CheckResult.detail below."""

    @field_validator("assumptions")
    @classmethod
    def _assumptions_not_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("assumptions must not be empty when an estimator is present")
        return v


class CheckResult(BaseModel):
    """The return type of core/types.py's Check protocol -- one privacy
    measurement over a finished output frame.

    Three states (CheckStatus), not two: COULD_NOT_RUN ("we could not
    measure this") and NOT_CONFIGURED ("this pack didn't ask to measure
    this") must never collapse into one meaning, or a composite score
    over an incomplete measurement becomes indistinguishable from one
    over a deliberately narrower one -- the failure this model exists to
    prevent (PHASE_3_PLAN.md section 3.2).

    Lives in core/models.py, not validate/models.py, for the same reason
    Classification does: it is the return type of a core Protocol
    (Check), and core/ never imports from a lower layer (CLAUDE.md
    section 5) -- validate/models.py holds types that are internal to the
    validate/ package's own implementation instead.
    """

    model_config = ConfigDict(frozen=True)

    name: str
    status: CheckStatus
    score: float | None
    """0.0 = no risk, 1.0 = maximal risk. Required (and in [0, 1]) when
    status is OK; must be None otherwise -- enforced below, so a
    COULD_NOT_RUN or NOT_CONFIGURED result can never carry a number that
    looks like a measurement."""
    reason_code: str | None = None
    detail: dict[str, int | float | str] = {}
    """Counts, rates, and column names only -- the type itself is the
    enforcement mechanism (PHASE_3_PLAN.md section 2.1's rule, applied to
    this new surface): there is no way to nest a group's actual
    quasi-identifier value combination inside a flat dict[str, int |
    float | str]."""
    estimator: EstimatorNote | None = None

    @model_validator(mode="after")
    def _score_matches_status(self) -> CheckResult:
        if self.status == CheckStatus.OK:
            if self.score is None:
                raise ValueError("score is required when status is OK")
            if not (0.0 <= self.score <= 1.0):
                raise ValueError(f"score must be in [0, 1], got {self.score}")
        elif self.score is not None:
            raise ValueError(f"score must be None when status is {self.status.value}")
        return self

    @model_validator(mode="after")
    def _estimator_only_when_ok(self) -> CheckResult:
        if self.estimator is not None and self.status != CheckStatus.OK:
            raise ValueError(f"estimator must be None when status is {self.status.value}")
        return self


class Record(BaseModel):
    """Row-level canonical model. Value-bearing -- redacts in repr/str.

    Not materialized anywhere in Phase 0's actual data path (classification
    only touches schema); defined now because it is part of the canonical
    data model reserved for later value-bearing phases, and its redaction
    behavior is established now as a permanent safety property of the
    class, per CLAUDE.md rule 1.

    frozen=True blocks reassigning `values` or `row_id` after construction,
    but does NOT deep-freeze the mapping's contents -- if the underlying
    object is a plain dict, in-place mutation of it is still possible at
    runtime. Phase 0 does not build a fully immutable value container for
    this (out of scope); `values` is typed as `Mapping[str, Any]` rather
    than `dict[str, Any]` as a mild signal of read-only intent. The
    redacted repr/str below is the actual leakage control that matters,
    not this mutability claim.
    """

    model_config = ConfigDict(frozen=True)

    values: Mapping[str, Any]
    row_id: int

    def __repr__(self) -> str:
        return f"Record(row_id={self.row_id}, fields={sorted(self.values)}, values=<redacted>)"

    __str__ = __repr__


class VaultKeyConfig(BaseModel):
    """A transit key's policy-level configuration, as read back from Vault
    -- the return type of core/types.py's VaultClient.read_key_config().
    Lives in core/models.py, not vault/models.py, for the same reason
    CheckResult does: it is the return type of a core Protocol
    (VaultClient), and core/ never imports from a lower layer (CLAUDE.md
    section 5) -- vault/ sits below core/, so a vault-specific return type
    still has to live here.

    Fields are exactly what docs/adr/0026's startup check and
    transforms/tokenize.py's key-lifecycle operations need to read back --
    not a full mirror of Vault's response shape (extra fields like `keys`,
    `kdf`, `type` are real but unused by anything in this engine today, and
    are not carried here; add them only when something actually consumes
    them, not speculatively)."""

    model_config = ConfigDict(frozen=True)

    name: str
    convergent_encryption: bool
    derived: bool
    convergent_encryption_version: int
    """See docs/adr/0026: 3 and -1 both mean "verified-safe v3" on Vault
    versions that moved version-tracking to each key version -- -1 is not
    itself a failure signal. Any OTHER value (0, 1, 2) fails the startup
    check."""
    latest_version: int
    min_decryption_version: int
    min_encryption_version: int
    min_available_version: int


FailureKind = Literal["systemic", "quarantine_rate", "gate_block"]
"""The three no-data outcomes Phase 5 pinned by test (gate BLOCK -> manifest,
no data; quarantine-rate -> neither; systemic -> neither, PHASE_5_PLAN.md
section 1.2). Canonical home for this literal: both observability/metrics.py
(a Prometheus label) and JobRecord.failure_kind below need the exact same
three values, and a metric label and a job-state field silently drifting
apart is exactly the "parallel lists drift" failure CLAUDE.md section 8
warns about -- so there is exactly one definition, imported by both, not
two copies kept in sync by hand. A restart-interrupted job (JobStore.
recover_interrupted below) is classified "systemic": the process could not
be trusted to finish, the same fail-closed reasoning as any other engine
fault, never its own fourth value invented ad hoc."""


class JobStatus(str, Enum):
    """An async run's lifecycle state (core/types.py's JobStore protocol,
    PHASE_6_PLAN.md section 2.5 / step 4). Four states, not collapsed:
    PENDING exists separately from RUNNING so a caller can distinguish
    "accepted, not yet started" from "actually executing" -- the FastAPI
    trigger endpoint (Step 5) returns a job_id the instant it is accepted,
    before a worker has picked it up."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class JobRecord(BaseModel):
    """The return/persisted type of core/types.py's JobStore protocol --
    lives in core/models.py, not jobs/models.py, for the same reason
    VaultKeyConfig does above: it is the return type of a core Protocol,
    and core/ never imports from a lower layer (CLAUDE.md section 5), so a
    jobs/-specific return type still has to live here.

    job_id doubles as the pipeline's own run_id (orchestrator.py's
    run_pipeline(run_id=...) parameter, docs/adr/0032) -- one identifier,
    not two kept in step by convention. A caller that creates a job and
    then calls run_pipeline(run_id=job_id) gets the same value in the job
    store, every log line the run emits, the manifest, and the audit
    trail, with no separate join key to keep aligned.

    manifest_path is populated only on SUCCEEDED, and only ever an
    internal, operator-local filesystem path -- never returned to an API
    caller directly (PHASE_6_PLAN.md section 2.1: an API response carries
    an opaque handle, never a path). A future FastAPI status endpoint
    reads *through* this path to answer a status query (gate decision,
    row counts) rather than this record duplicating manifest fields that
    could drift from it -- the same "reference, don't duplicate" relationship
    section 3 establishes between the audit trail and the manifest
    (docs/adr/0030)."""

    model_config = ConfigDict(frozen=True)

    job_id: str
    domain_pack: str
    status: JobStatus
    created_at: dt.datetime
    started_at: dt.datetime | None = None
    finished_at: dt.datetime | None = None
    failure_kind: FailureKind | None = None
    manifest_path: Path | None = None
