"""Typed exception hierarchy, rooted at PrivacyEngineError.

Two branches, per CLAUDE.md rule 5:

- SystemicError: the run as a whole cannot be trusted. Abort, no partial
  output. Raised in Phase 0 for configuration and taxonomy problems and
  unreadable sources.
- ValueLevelError: one value/row/field is malformed. Quarantine it, count
  it, keep running. Not raised anywhere in Phase 0 -- no transforms or
  validators exist yet to produce a per-value failure. Stubbed now so
  Phase 1 (transforms) and Phase 3 (validate) inherit a stable base rather
  than introducing a new hierarchy branch later.

No exception in this module may include a raw sensitive value in its
message -- callers pass field names, counts, and reason codes, never values.
"""

from __future__ import annotations


class PrivacyEngineError(Exception):
    """Root of all Privacy Engine exceptions."""


# --- Systemic failures: abort the run, no partial output. ------------------


class SystemicError(PrivacyEngineError):
    """Base for failures that invalidate the entire run."""


class ConfigurationError(SystemicError):
    """Settings failed validation at startup (missing/invalid env, bad path, etc.)."""

    def __init__(self, key: str, reason: str) -> None:
        self.key = key
        self.reason = reason
        super().__init__(f"configuration error for {key!r}: {reason}")


class TaxonomyError(SystemicError):
    """A taxonomy cannot be trusted to classify fields.

    Covers both load-time defects (malformed YAML, schema-invalid rules,
    duplicate ids, an obvious exact-vs-exact conflict, an invalid
    union_group) and a classify-time ambiguity discovered against a real
    field (multiple highest-precedence rules disagree on category for that
    field, without all sharing one union_group -- see classify/matcher.py's
    AmbiguousMatchError and docs/adr/0013). Either way the taxonomy cannot
    safely answer the question it was asked, so the run aborts rather than
    guessing.
    """

    def __init__(self, taxonomy_path: str, reason: str) -> None:
        self.taxonomy_path = taxonomy_path
        self.reason = reason
        super().__init__(f"taxonomy error in {taxonomy_path}: {reason}")


class SourceError(SystemicError):
    """A source cannot be read at all (missing file, unparseable schema, etc.).

    Distinct from a bad *value* inside an otherwise-readable source -- that
    is ValueLevelError territory once row-level validation exists (Phase 1+).
    """

    def __init__(self, source_path: str, reason: str) -> None:
        self.source_path = source_path
        self.reason = reason
        super().__init__(f"source error reading {source_path}: {reason}")


class ProhibitedFieldError(SystemicError):
    """One or more fields classified as Category.PROHIBITED (e.g. a card
    CVV) reached the pipeline. Raised by orchestrator.py immediately after
    classification, before source.read() or any transform resolution.

    Never a per-field quarantine -- a prohibited field means something
    upstream (source selection, taxonomy authoring) is already broken, and
    quarantining it would produce a plausible-looking output that silently
    dropped a field that should never have been ingested at all.
    """

    def __init__(self, fields: list[str]) -> None:
        self.fields = fields
        super().__init__(f"prohibited field(s) present, aborting: {sorted(fields)}")


class TransformResolutionError(SystemicError):
    """An action name resolved by transform_config.yaml has no entry in the
    transform registry. A config/registry mismatch -- systemic, not a
    per-value condition."""

    def __init__(self, action: str) -> None:
        self.action = action
        super().__init__(f"no transform registered for action {action!r}")


class CheckResolutionError(SystemicError):
    """A check name declared in policy.yaml's validation.checks block has
    no entry in validate/registry.py. Mirrors TransformResolutionError --
    policy/validator.py's Phase 3 startup check ("every enabled check name
    is registered") should catch this before any data is read, so
    reaching this at runtime signals that check was bypassed."""

    def __init__(self, check_name: str) -> None:
        self.check_name = check_name
        super().__init__(f"no check registered for name {check_name!r}")


class GateOverrideRefusedError(SystemicError):
    """A --force request was refused by validate/gate.py: either the
    natural decision is BLOCK (CRITICAL risk, or an incomplete
    measurement -- PHASE_3_PLAN.md decision 11, never overridable), or
    the required --force-reason / PRIVACY_ENGINE_OPERATOR identity was
    not supplied (decision 12). Never silently ignored, and never a
    fallback identity (no $USER, no getpass.getuser(), no hostname) --
    an auto-derived identity would look like accountability in the audit
    trail while recording whoever happened to run the process."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"gate override refused: {reason}")


class RedactionEngineError(SystemicError):
    """The NER model or a pack's recognizers.yaml failed to load --
    PHASE_4_PLAN.md section 2.2: systemic, never degraded to a per-value
    quarantine. A run that quietly stopped redacting is worse than one
    that stopped outright, so this always aborts the run before any
    output is written -- never a silent fallback to passthrough or
    suppress_column."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"redaction engine error: {reason}")


class PolicyError(SystemicError):
    """A policy.yaml, domains/_base/identifiers.yaml, or (pre-Phase-2-
    rename) transform_config.yaml file cannot be trusted to resolve
    actions -- malformed YAML, schema-invalid rules, a declared
    level_index a rule doesn't define, a rank/monotonicity/union-tie
    violation, or a missing special-category justification (policy/
    validator.py). Mirrors TaxonomyError's shape for the equivalent
    failure mode in classify/. Named PolicyError, not TransformConfigError
    (Phase 1's name) -- CLAUDE.md section 10: no backwards-compatibility
    shim, every reference updated in the same change."""

    def __init__(self, reason: str, path: str | None = None) -> None:
        self.reason = reason
        self.path = path
        message = f"policy error: {reason}"
        if path is not None:
            message = f"policy error in {path}: {reason}"
        super().__init__(message)


class ColumnAliasError(SystemicError):
    """A domain pack's column_aliases.yaml cannot be trusted to normalise a
    source's column names -- malformed YAML, an ambiguous alternate name
    (declared for two different canonical names), or, at resolve time
    against a real source, a set of renames that would collide two source
    columns onto the same canonical name. A present-but-broken alias file
    is a real config bug, distinct from a domain pack that simply has no
    column_aliases.yaml at all (aliasing is optional, not required)."""

    def __init__(self, source: str, reason: str) -> None:
        self.source = source
        self.reason = reason
        super().__init__(f"column alias error for {source}: {reason}")


class SinkSchemaError(SystemicError):
    """A frame handed to a Sink does not match its declared output schema.
    Never inferred and silently reconciled -- a schema mismatch means the
    orchestrator's own bookkeeping is wrong, which is a bug, not a
    data-quality signal."""

    def __init__(self, expected: list[str], actual: list[str]) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"sink schema mismatch: expected {expected}, got {actual}")


class SinkWriteError(SystemicError):
    """A Sink could not write its output at all (disk full, permission
    denied, an unexpected serialization failure). A partial write is a
    failed run: sinks write to a temporary location and only replace the
    real destination on success, so this error always means no output
    file exists at the destination path."""

    def __init__(self, destination: str, reason: str) -> None:
        self.destination = destination
        self.reason = reason
        super().__init__(f"sink write error for {destination}: {reason}")


class VaultConnectionError(SystemicError):
    """A Vault operation (encrypt/decrypt/rotate/trim/config-read) failed --
    connectivity, authentication, or a Vault-side error response. PHASE_5_
    PLAN.md section 1.2: a Vault outage is systemic, never a per-value
    quarantine -- the desired behaviour is abort-with-nothing (no data, no
    manifest), the same fail-closed instinct as RedactionEngineError, never
    a silent fallback to passthrough or suppress_column. Wraps whatever the
    underlying client library raised so callers only ever catch
    PrivacyEngineError subclasses -- never a raw hvac.exceptions.VaultError.
    """

    def __init__(self, operation: str, reason: str) -> None:
        self.operation = operation
        self.reason = reason
        super().__init__(f"vault operation {operation!r} failed: {reason}")


class VaultKeyConfigurationError(SystemicError):
    """A transit key is not configured the way reversible_encrypt requires
    -- docs/adr/0026's startup check: convergent_encryption and derived
    must both be true, and convergent_encryption_version must be 3 OR -1
    (verified-safe on Vault versions that moved version-tracking to each
    key version -- see the ADR for why -1 is not simply rejected). Never
    silently proceed with a key that might not be deterministic; abort
    before any data is read, the same class of check as Phase 4's
    min_redaction_recall benchmark precondition."""

    def __init__(self, key_name: str, reason: str) -> None:
        self.key_name = key_name
        self.reason = reason
        super().__init__(f"vault key {key_name!r} is not safely configured: {reason}")


class DetokenisationAuditRequiredError(SystemicError):
    """A detokenise() call was refused because either the required
    operator identity (PRIVACY_ENGINE_OPERATOR -- never a fallback to
    $USER, getpass.getuser(), or a hostname, the exact same stance
    GateOverrideRefusedError takes) was not supplied, or the append-only
    audit log entry could not be written. PHASE_5_PLAN.md section 1.3:
    "No detokenisation code path merges before its audit path exists" --
    read literally at the code level, not just the build-order level, a
    decrypt must never happen without a corresponding, already-written
    audit entry. Never a silent skip-the-audit-and-decrypt-anyway
    fallback, however inconvenient that is operationally."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"detokenisation refused: {reason}")


class ErasureAuditRequiredError(SystemicError):
    """An erase_subject_with_audit() call was refused because either the
    required operator identity (PRIVACY_ENGINE_OPERATOR -- never a
    fallback to $USER, getpass.getuser(), or a hostname) was not
    supplied, or the append-only audit log entry could not be written.
    Mirrors DetokenisationAuditRequiredError's exact discipline, applied
    to an operation that is IRREVERSIBLE rather than merely  # noqa: claim-reviewed
    disclosive: a call that erased Vault key material with no
    corresponding audit entry would leave no record that it ever
    happened at all. Never a silent skip-the-audit-and-erase-anyway
    fallback, however inconvenient that is operationally -- docs/adr/0038."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"erasure refused: {reason}")


class JobStoreError(SystemicError):
    """A JobStore operation (core/types.py's protocol) could not complete --
    an unreadable/corrupt job record, a write failure, a duplicate job_id
    on create, or a state-transition request that does not match the
    job's current status (e.g. mark_succeeded called on a job that is not
    RUNNING). PHASE_6_PLAN.md section 2.5's job store is the second
    mutable state the engine holds (after Phase 5's per-subject Vault
    keys) -- the same fail-closed instinct applies: an inconsistent job
    record must never be silently patched over or overwritten, because a
    caller (a FastAPI status endpoint, a restart-recovery scan) relies on
    the stored state being an honest record of what actually happened."""

    def __init__(self, job_id: str, reason: str) -> None:
        self.job_id = job_id
        self.reason = reason
        super().__init__(f"job store error for job {job_id!r}: {reason}")


class FixtureConfigError(SystemicError):
    """A domain pack's fixtures.yaml (PHASE_7_PLAN.md section 1, synth/)
    cannot be trusted to generate synthetic data -- malformed YAML,
    schema-invalid fields, or a declared Faker provider that does not
    exist (or is not callable) on a Faker instance. Mirrors PolicyError's
    shape exactly: `path` is set when the failure is file-level (the
    loader, synth/config.py), omitted when it is field-level (the
    generator, synth/generator.py, where `reason` already names the
    field) -- one error class, two failure granularities, since both mean
    the same thing: the config cannot safely answer the question it was
    asked, so generation aborts rather than guessing or silently skipping
    a field."""

    def __init__(self, reason: str, path: str | None = None) -> None:
        self.reason = reason
        self.path = path
        message = f"fixture config error: {reason}"
        if path is not None:
            message = f"fixture config error in {path}: {reason}"
        super().__init__(message)


class DatabaseSourceConfigError(SystemicError):
    """A database source's structured config (PHASE_7_PLAN.md section 3,
    io/sources/database.py) cannot be trusted to build a query -- malformed
    YAML, schema-invalid fields, an identifier (table/schema/column name)
    that fails the format check, an ordering_key entry not present in
    `columns`, or an unsupported filter operator. Mirrors FixtureConfigError's
    shape (reason, optional path) for the equivalent failure mode in a
    different domain-pack config file."""

    def __init__(self, reason: str, path: str | None = None) -> None:
        self.reason = reason
        self.path = path
        message = f"database source config error: {reason}"
        if path is not None:
            message = f"database source config error in {path}: {reason}"
        super().__init__(message)


class OrderingKeyNotUniqueError(SystemicError):
    """A database source's declared `ordering_key` (PHASE_7_PLAN.md
    section 3) is not actually unique across the rows a query returned --
    CLAUDE.md section 4 requires byte-identical output for the same
    input, and a SQL query without a total ordering has no guaranteed  # noqa: claim-reviewed
    row order between runs. Ties break arbitrarily, silently, and the golden
    test goes flaky in a way that looks like an unrelated regression.

    The uniqueness assertion in `ordering_key` is checked against the
    real rows returned by THIS run, never merely trusted from the pack's
    own declaration or a stale table constraint -- every other claim in
    this project is measured rather than asserted, and determinism is no
    exception. Fail closed: abort, no output, before the frame is handed
    to classification."""

    def __init__(
        self,
        ordering_key: list[str],
        row_count: int,
        unique_count: int | None = None,
        *,
        reason: str | None = None,
    ) -> None:
        """`reason`, when given, replaces the default count-based message
        entirely -- used for the null case (io/sources/database.py),
        where "N unique combinations" would misdescribe a row lost to a
        NULL ordering-key value, not to a genuine duplicate."""
        self.ordering_key = ordering_key
        self.row_count = row_count
        self.unique_count = unique_count
        detail = reason or (f"{unique_count} unique combinations across {row_count} rows")
        super().__init__(
            f"ordering_key {ordering_key} is not unique across the returned rows: "
            f"{detail} -- a database source's ordering_key must be a total, unique "
            "ordering (CLAUDE.md section 4); declare a combination that is genuinely unique"
        )


class QuarantineRateExceededError(SystemicError):
    """A column's quarantine rate crossed the configured
    max_quarantine_rate threshold. Escalates a run that would otherwise
    quietly emit a dataset that is mostly holes into an aborted run with no
    output -- CLAUDE.md rule 5."""

    def __init__(self, field_name: str, quarantined: int, total: int, threshold: float) -> None:
        self.field_name = field_name
        self.quarantined = quarantined
        self.total = total
        self.threshold = threshold
        rate = quarantined / total if total else 0.0
        super().__init__(
            f"quarantine rate for {field_name!r} is {rate:.1%} "
            f"({quarantined}/{total}), exceeding threshold {threshold:.1%}"
        )


# --- Value-level failures: quarantine the offending value, run continues. --
# NOT raised anywhere in Phase 0. Stubbed so Phase 1/3 inherit a stable base.


class ValueLevelError(PrivacyEngineError):
    """Base for failures scoped to a single value/row/field.

    Should be quarantined with a reason code while the rest of the run
    proceeds. Phase 1 (transforms) and Phase 3 (validate) will subclass this.
    """

    def __init__(self, reason_code: str, field_name: str | None = None) -> None:
        self.reason_code = reason_code
        self.field_name = field_name
        message = f"value-level failure ({reason_code})"
        if field_name is not None:
            message += f" in field {field_name!r}"
        super().__init__(message)
