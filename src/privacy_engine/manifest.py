"""The run manifest -- without it the output is not auditable (CLAUDE.md
section 12). Every run produces its data and its manifest together, or not
at all: manifest writing is the last step of orchestrator.py's pipeline,
only after the sink's own write has succeeded, and uses the same
temp-file-then-replace atomic pattern as the sinks.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from pydantic import BaseModel, ConfigDict, model_validator

from privacy_engine.policy.schema import Justification
from privacy_engine.transforms.suppress import SuppressionReport
from privacy_engine.validate.models import GateDecision, GateOverride, RiskLevel, ValidationReport

PIPELINE_VERSION = "5"
"""Manifest schema version, bumped on breaking shape changes -- distinct
from pyproject.toml's package version. "5" (was "4" in Phase 4): adds
reversible_tokens_released and subject_key_naming_key_identifier below
(PHASE_5_PLAN.md section 4's "gate blind spot, third occurrence" --
reversible tokens are a higher-risk artefact invisible to a composite
that measures quasi-identifier linkage only, same treatment
direct_identifiers_released and free_text_columns_released already got)
-- see docs/adr/0027 for the mechanism and docs/adr/0016/0023 for the
"3"/"4" bumps this one follows."""


class ColumnOutcome(BaseModel):
    model_config = ConfigDict(frozen=True)

    field_name: str
    categories: list[str]
    matched_rules: list[str]
    resolved_by: str
    """Which candidate actually won resolution -- "rule:<rule_id>" or
    "category_fallback:<category>" (policy/resolver.py). An auditor asking
    why a multi-category field ended up with a particular action reads
    this, not a YAML diff."""
    justification: Justification | None
    """The Justification that applied to the winning candidate, if any --
    always None unless resolved_by names a special-category-reachable
    entry with a non-suppress action (policy/validator.py section 5.3).
    Structurally complete whenever present: Justification's own field
    validators (policy/schema.py) already guarantee no blank field, and
    that guarantee is inherited automatically here as a nested Pydantic
    model, not re-checked."""
    action: str
    config: dict[str, object]
    """The resolved config actually used for this column -- NEVER
    includes 'key' (CLAUDE.md section 12: "key identifier and version --
    never the key"). Guarded by the validator below as well as by
    policy/schema.py's own load-time check on the source YAML; this is
    defense in depth at the point the manifest is built."""
    null_count: int
    quarantined_count: int
    quarantine_reasons: dict[str, int]

    @model_validator(mode="after")
    def _config_never_carries_a_key(self) -> ColumnOutcome:
        if "key" in self.config:
            raise ValueError(
                f"manifest ColumnOutcome for {self.field_name!r} must never carry "
                "a 'key' in its recorded config"
            )
        return self

    @model_validator(mode="after")
    def _justification_not_blank_when_present(self) -> ColumnOutcome:
        # Defense in depth, at the manifest audit boundary itself -- policy/
        # schema.py's Justification already rejects a blank field at its own
        # construction time, so this can only ever fire if something
        # bypassed that (e.g. model_construct). Mirrors
        # _config_never_carries_a_key's belt-and-braces stance above.
        j = self.justification
        if j is not None:
            blank = [
                name
                for name in ("article_6_basis", "article_9_condition", "author", "note")
                if not getattr(j, name).strip()
            ]
            if blank:
                raise ValueError(
                    f"manifest ColumnOutcome for {self.field_name!r} has a justification "
                    f"with blank field(s): {', '.join(blank)}"
                )
        return self


class RedactionBenchmarkInfo(BaseModel):
    """One distinct benchmark lookup this run actually consulted to
    authorise releasing free text -- the exact (model_name, model_version,
    threshold, recognizer_set_hash) key, plus the overall recall value
    that was checked against validation.min_redaction_recall (PHASE_4_
    PLAN.md section 0.1). Lets an auditor independently re-verify against
    the committed tests/fixtures/redaction_benchmarks.json without
    re-running anything. One entry per distinct key actually used --
    multiple free-text columns sharing the same configuration produce one
    entry, not one per column (free_text_columns_released already lists
    the columns)."""

    model_config = ConfigDict(frozen=True)

    model_name: str
    model_version: str
    threshold: float
    recognizer_set_hash: str
    overall_recall: float | None
    """None only if the corpus had nothing to measure overall recall
    against for this configuration -- still a valid, benchmarked entry
    (policy/validator.py's floor check already ran, and passed, before
    this was ever recorded)."""


class RunManifest(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str
    pipeline_version: str = PIPELINE_VERSION
    domain_pack: str
    domain_pack_version: int
    policy_version: int
    key_identifier: str
    """The HMAC key's env var NAME (config/keys.py's hmac_key_env_var()),
    never the key value."""
    key_version: str = "v1"  # reserved for Phase 5's key rotation
    input_source: str
    """Source.source_id -- never row values."""
    input_row_count: int
    output_row_count: int
    reference_date: dt.date
    seed: int | None = None
    """None in Phase 1/2 -- no sampling or noise injection yet."""
    sink_format: str
    sink_options: dict[str, object]
    column_renames: dict[str, str] = {}
    """raw source column name -> canonical name, for any column renamed by
    a domain pack's optional column_aliases.yaml before classification.
    Empty if the pack has no such file, or nothing matched."""
    columns: list[ColumnOutcome]
    columns_suppressed: list[str]
    columns_suppressed_reasons: dict[str, str] = {}
    """Why each entry of columns_suppressed was removed: the resolution that
    won ("rule:<rule_id>" or "category_fallback:<category>", so a column no
    rule recognised reads "category_fallback:unclassified"),
    "output_allowlist" if it resolved to another action but is not on the
    allowlist, or "unknown_dtype_guard" if its type cannot be interpreted.
    Empty on manifests written before this field existed (docs/adr/0051)."""
    columns_dropped_by_allowlist: list[str] = []
    """A labelled SUBSET of columns_suppressed -- fields that resolved to
    a real action but were dropped anyway because policy.yaml declares an
    output_allowlist and this field isn't on it. Distinguishes "no safe
    transform" (columns_suppressed generally) from "not needed by this
    recipient" (this list specifically) -- one bookkeeping path, two
    labels, per docs/adr/0015."""
    allowlist_entries_unmatched: list[str] = []
    """output_allowlist entries that matched no field in THIS run's data
    -- recorded, not fatal, mirroring suppress_rare_skipped_rules. Without
    this, a typo in an allowlist entry would silently drop a column with
    no trace."""
    suppression: SuppressionReport | None
    suppress_rare_skipped_rules: list[str] = []
    """quasi_id_rules entries from policy.yaml that matched no present
    field in THIS run's data (or whose only match was suppress_column'd),
    and were skipped rather than aborting the run. Empty if suppress_rare
    isn't configured, or every configured rule resolved. Non-empty means
    k-anonymity grouped on fewer quasi-identifiers than configured --
    worth a human's attention, not a silent difference."""
    validation: ValidationReport | None
    """Per-check detail (validate/models.py) -- None only when every
    enabled check short-circuited before running at all is impossible in
    practice (checks always run and report something), but the type
    stays optional because a pack could theoretically declare zero
    enabled checks pre-startup-validation; policy/validator.py's weight-
    sum-to-1.0 check already rejects that pack before any run reaches
    here, so this is None in no real run."""
    composite_score: float | None
    """None exactly when validate/scorer.py could not average anything --
    any enabled check COULD_NOT_RUN, or every enabled check turned out
    NOT_CONFIGURED (PHASE_3_PLAN.md decision 8, and scorer.py's documented
    extension of it)."""
    risk_level: RiskLevel | None
    """None exactly when composite_score is None -- no score, no level."""
    gate_decision: GateDecision
    """Required, never optional (CLAUDE.md section 1 rule 7: "no output
    reaches a sink without a validation verdict attached") -- the type
    itself enforces this: a RunManifest cannot be constructed without one."""
    gate_override: GateOverride | None = None
    """Present only when --force actually changed a HOLD into an APPROVE
    -- records both the override and the decision it replaced
    (PHASE_3_PLAN.md section 6.4)."""
    weights_renormalised: bool = False
    checks_not_configured: list[str] = []
    direct_identifiers_released: list[str] = []
    """Output columns whose classification carries DIRECT_IDENTIFIER and
    whose resolved action is not pseudonymise, reversible_encrypt, or
    suppress_column -- recorded, never scored (decision 14, PHASE_3_
    PLAN.md section 5.4; reversible_encrypt added to the protecting set in
    Phase 5, docs/adr/0027 -- its output is Vault ciphertext, not
    cleartext). Every check in this phase measures quasi-identifier
    linkage risk only; a released direct identifier (for
    example a national ID a policy routes to passthrough) would
    otherwise be invisible to the composite score entirely. Sorted; empty
    when none."""
    free_text_columns_released: list[str] = []
    """Output columns whose resolved action is redact_free_text --
    PHASE_4_PLAN.md section 8's Step 7. Sorted; empty when the pack
    routes nothing to redact_free_text (every run before Step 9's golden
    regeneration). Mirrors direct_identifiers_released's shape/placement:
    recorded for audit, not itself scored by any check."""
    redaction_benchmarks_consulted: list[RedactionBenchmarkInfo] = []
    """One entry per distinct benchmark lookup key actually used to
    authorise this run's free-text release -- empty exactly when
    free_text_columns_released is empty. See RedactionBenchmarkInfo."""
    reversible_tokens_released: list[str] = []
    """Output columns whose resolved action is reversible_encrypt --
    PHASE_5_PLAN.md section 4's gate-blind-spot note, the same treatment
    direct_identifiers_released and free_text_columns_released already
    got: every validation check in this engine measures quasi-identifier
    linkage risk, and reversible ciphertext -- unlike every other
    protective action -- has a path back to the original value given
    Vault access, which is a materially different risk profile a
    composite score cannot see. Sorted; empty when the pack routes
    nothing to reversible_encrypt. Recorded for audit, never scored."""
    subject_key_naming_key_identifier: str | None = None
    """config/keys.py's subject_key_naming_key_env_var() -- the env var
    NAME used to derive this run's per-subject Vault key names, never the
    key value (CLAUDE.md section 12). None exactly when
    reversible_tokens_released is empty. Deliberately NOT a single global
    "key version" the way pseudonymise's key_identifier/key_version pair
    is above: reversible_encrypt's key material is genuinely per-subject
    (crypto-shredding, docs/adr/0025), so there is no one Vault key
    version to name for the whole run -- recording a fabricated single
    version here would misrepresent the mechanism."""
    started_at: dt.datetime
    finished_at: dt.datetime

    @model_validator(mode="after")
    def _subject_key_naming_key_identifier_iff_reversible_tokens_released(self) -> RunManifest:
        if bool(self.reversible_tokens_released) != bool(self.subject_key_naming_key_identifier):
            raise ValueError(
                "reversible_tokens_released and subject_key_naming_key_identifier must be "
                "empty/None or non-empty/set together -- a release with no recorded naming "
                "key, or a naming key backing no released column, is a manifest bug"
            )
        return self

    @model_validator(mode="after")
    def _finished_not_before_started(self) -> RunManifest:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not be before started_at")
        return self

    @model_validator(mode="after")
    def _redaction_benchmarks_consulted_iff_free_text_released(self) -> RunManifest:
        if bool(self.free_text_columns_released) != bool(self.redaction_benchmarks_consulted):
            raise ValueError(
                "free_text_columns_released and redaction_benchmarks_consulted must be "
                "empty or non-empty together -- a release with no consulted benchmark, or "
                "a consulted benchmark backing no released column, is a manifest bug"
            )
        return self


def write_manifest_atomically(manifest: RunManifest, *, destination: Path) -> None:
    """Write to destination + '.tmp', then Path.replace() into place --
    same pattern as the sinks (io/sinks/parquet.py, csv.py). Called only
    after the sink's own write has succeeded (CLAUDE.md section 12: a
    partial write is a failed run)."""
    tmp = destination.with_suffix(destination.suffix + ".tmp")
    tmp.write_text(manifest.model_dump_json(indent=2))
    tmp.replace(destination)


def read_manifest(path: Path) -> RunManifest:
    """The read side of write_manifest_atomically -- PHASE_6_PLAN.md
    section 2.1's status/detail API responses (Step 5) read a run's
    manifest THROUGH the job store's stored manifest_path rather than the
    job record duplicating manifest fields (docs/adr/0033's "reference,
    don't duplicate" relationship, mirroring docs/adr/0030's identical
    choice for the audit trail). Pydantic validates the shape on load, so
    a manifest written by an incompatible PIPELINE_VERSION fails loudly
    here rather than being silently misread."""
    return RunManifest.model_validate_json(path.read_text())
