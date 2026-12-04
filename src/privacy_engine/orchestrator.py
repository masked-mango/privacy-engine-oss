"""classify -> resolve action -> apply -> suppress_rare -> validate ->
gate -> write (if approved) -> manifest.

No `if action == ...` for dispatch -- see transforms/registry.py. The
orchestrator resolves an action string via resolve_action() and looks it
up with get_transform(); it never branches on the action name itself.
Same discipline for checks: validate/registry.py's get_check(), never a
branch on check name.

Phase 3 inverts a Phase 1/2 invariant: validate+gate now run BEFORE
sink.write(), not after -- CLAUDE.md section 1 rule 7 requires a
validation verdict attached before any output reaches a sink, so the
order has to be gate-then-write, not write-then-record. A HOLD or BLOCK
decision means sink.write() is never called at all: the manifest is
still written (a blocked run is the single most important run to be able
to audit later), but there is no data file. See docs/adr/0019.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import polars as pl
from presidio_analyzer import PatternRecognizer

from privacy_engine.classify.classifier import TaxonomyClassifier
from privacy_engine.classify.taxonomy import Taxonomy, load_taxonomy
from privacy_engine.config.keys import (
    resolve_hmac_key,
    resolve_subject_key_naming_key,
    subject_key_naming_key_env_var,
)
from privacy_engine.core.errors import (
    PolicyError,
    ProhibitedFieldError,
    QuarantineRateExceededError,
)
from privacy_engine.core.models import Category, CheckResult, Classification, Field, FieldDType
from privacy_engine.core.types import Sink, Source, VaultClient
from privacy_engine.io.sources.aliasing import apply_column_aliases
from privacy_engine.manifest import (
    ColumnOutcome,
    RedactionBenchmarkInfo,
    RunManifest,
    write_manifest_atomically,
)
from privacy_engine.observability.audit import (
    RunCompletedAuditEntry,
    RunCompletedPayload,
    write_audit_entry,
)
from privacy_engine.observability.logging import bound_run_id
from privacy_engine.policy.loader import load_policy
from privacy_engine.policy.resolver import resolve_action
from privacy_engine.policy.schema import Justification, Policy
from privacy_engine.policy.validator import (
    find_benchmark_entry,
    policy_uses_action,
    validate_policy_against_taxonomy,
)
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.transforms.identifiers import IdentifiersConfig, load_identifiers
from privacy_engine.transforms.recognizers import (
    RECOGNIZERS_FILENAME,
    load_recognizers,
    recognizer_set_hash,
)
from privacy_engine.transforms.redact import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    RedactionBenchmarkEntry,
    load_redaction_benchmarks,
)
from privacy_engine.transforms.registry import get_transform
from privacy_engine.transforms.suppress import SuppressionReport, suppress_rare
from privacy_engine.validate.gate import apply_gate
from privacy_engine.validate.models import GateDecision, ValidationReport
from privacy_engine.validate.registry import get_check
from privacy_engine.validate.scorer import compute_composite_score
from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.erasure import verify_vault_convergent_encryption_at_startup
from privacy_engine.vault.subject_keys import verify_subject_key_naming_scheme_version

_IDENTIFIERS_PATH_SUFFIX = Path("_base") / "identifiers.yaml"
_DEFAULT_REDACTION_BENCHMARKS_PATH = Path("tests") / "fixtures" / "redaction_benchmarks.json"
"""Matches config/settings.py's domains_root convention (a CWD-relative
default, not a Path(__file__)-derived one) -- PHASE_4_PLAN.md section 0.1
names this exact path as the committed release artifact the engine
consults at startup."""
_UNKNOWN_DTYPE_RESOLVED_BY = "unknown_dtype_guard"
"""Not a real policy/resolver.py provenance string -- the UNKNOWN-dtype
defensive guard (step 4 below) never calls resolve_action() at all, so
this is a placeholder. It never reaches ColumnOutcome (that action is
always suppress_column, and suppress_column'd fields are skipped before
ColumnOutcome is built); it appears in columns_suppressed_reasons."""

# Actions whose output column is always a string, regardless of the input
# column's original dtype. "passthrough" is deliberately absent -- it
# keeps the field's original dtype.
_STRING_OUTPUT_ACTIONS = frozenset(
    {
        "pseudonymise",
        "generalise_age",
        "generalise_numeric_band",
        "generalise_structured_code",
        "generalise_date",
        "redact_free_text",
        "reversible_encrypt",
    }
)
_QUARANTINE_CAPABLE_ACTIONS = frozenset(
    {
        "generalise_age",
        "generalise_numeric_band",
        "generalise_structured_code",
        "generalise_date",
        "redact_free_text",
        "reversible_encrypt",
    }
)
"""reversible_encrypt's ONLY quarantine reason is a missing/blank subject
id for a given row -- a value-level, per-row condition (CLAUDE.md section
1 rule 5) transforms/tokenize.py catches before ever calling Vault. This
is orthogonal to, and never used for, a Vault CONNECTIVITY failure --
that propagates uncaught out of the transform and aborts the whole run
with no data and no manifest (PHASE_5_PLAN.md section 1.2), regardless of
this frozenset's membership. Superseded docs/adr/0025's earlier "excluded
until built and tested" caveat now that both are built and tested
separately (docs/adr/0027)."""
_ACTIONS_THAT_PROTECT_A_DIRECT_IDENTIFIER = frozenset(
    {"pseudonymise", "suppress_column", "reversible_encrypt"}
)
"""reversible_encrypt output is Vault ciphertext, never cleartext, so a
DIRECT_IDENTIFIER routed through it is correctly excluded from
direct_identifiers_released -- it is not "released in the clear". It gets
its own, separate visibility instead: reversible_tokens_released
(manifest.py), per PHASE_5_PLAN.md section 4's gate-blind-spot note --
recorded and printed, never scored, exactly like direct_identifiers_
released and free_text_columns_released."""
_SUBJECT_ID_RAW_COLUMN = "__reversible_encrypt_subject_id_raw__"
"""The sidecar this module captures immediately after source.read(),
before the per-classification loop can overwrite policy.subject_id_
field's own column with whatever action THAT field itself resolves to
(pseudonymise, generalise_*, or reversible_encrypt on the identifier
itself are all legitimate). Every reversible_encrypt column's routing
must see the ORIGINAL subject id, not whatever the loop has done to that
column by the time a later classification is processed -- docs/adr/0027.
Stripped before collect() output the same way quarantine sidecars are
(transforms/_quarantine.py); never reaches a Sink."""


@dataclass(frozen=True)
class DomainPackStartupContext:
    """Everything a domain pack's startup validation resolves, before any
    row is read -- a plain dataclass, not a pydantic model, because this
    bundle never crosses a serialization boundary (no JSON, no manifest,
    no API response) and holds a VaultClient Protocol instance, which
    pydantic can only accept via arbitrary_types_allowed machinery this
    purely-internal type has no need for.

    Returned by validate_domain_pack_startup() below, which _run_pipeline
    calls for its own step 1/1a and PHASE_6_PLAN.md section 2.4's /ready
    endpoint (api/readiness.py) calls per served domain pack -- the same
    validation, one function, so a real run's startup checks and a
    readiness probe's checks can never silently drift apart (CLAUDE.md
    section 8's "parallel lists drift" risk, applied to two call sites
    running what must be identical logic rather than to a literal list).
    """

    taxonomy: Taxonomy
    policy: Policy
    recognizers: list[PatternRecognizer]
    redaction_benchmarks: list[RedactionBenchmarkEntry]
    recognizer_set_hash_value: str
    identifiers: IdentifiersConfig
    hmac_key: bytes
    uses_reversible_encrypt: bool
    vault_client: VaultClient | None
    subject_key_naming_key: bytes | None


def validate_domain_pack_startup(
    domain_pack: str, *, domains_root: Path, redaction_benchmarks_path: Path
) -> DomainPackStartupContext:
    """Steps 1 and 1a of a run's startup validation (see _run_pipeline's
    own comments for why these exist and in this order): load and
    cross-validate the pack's taxonomy/policy/recognizers, resolve its
    HMAC key, and -- only if the policy actually routes something to
    reversible_encrypt -- resolve and canary-check a Vault client. Raises
    whatever the underlying loaders/validators/resolvers raise
    (TaxonomyError, PolicyError, ConfigurationError,
    VaultKeyConfigurationError, ...), all SystemicError subclasses: this
    function never returns a partial or best-effort result, matching
    every other startup check in this codebase."""
    pack_dir = domains_root / domain_pack
    taxonomy = load_taxonomy(pack_dir / "taxonomy.yaml")
    policy = load_policy(pack_dir / "policy.yaml")
    pack_recognizers = load_recognizers(pack_dir / RECOGNIZERS_FILENAME)
    recognizers = pack_recognizers.to_pattern_recognizers() if pack_recognizers is not None else []
    redaction_benchmarks = load_redaction_benchmarks(redaction_benchmarks_path)
    recognizer_set_hash_value = recognizer_set_hash(pack_recognizers)
    validate_policy_against_taxonomy(
        taxonomy,
        policy,
        recognizer_set_hash_value=recognizer_set_hash_value,
        redaction_benchmarks=redaction_benchmarks,
    )
    identifiers = load_identifiers(domains_root / _IDENTIFIERS_PATH_SUFFIX)
    hmac_key = resolve_hmac_key(domain_pack)

    # Vault, only if this pack actually routes something to
    # reversible_encrypt -- conditional the same way recognizers/
    # redaction_benchmarks are for redact_free_text, not unconditional
    # like hmac_key: a pack that never uses reversible_encrypt must not
    # be forced to have a Vault server reachable at all. policy/
    # validator.py's own startup check already guarantees policy.  # noqa: claim-reviewed
    # subject_id_field is set whenever this is True.
    uses_reversible_encrypt = policy_uses_action(policy, "reversible_encrypt")
    vault_client: VaultClient | None = None
    subject_key_naming_key: bytes | None = None
    if uses_reversible_encrypt:
        # Checked BEFORE any Vault call, deliberately: a naming-scheme
        # mismatch means a subject key derived below would already be
        # wrong, so this must abort before resolve_vault_client() ever
        # runs, not after (docs/adr/0037, PHASE_6_PLAN.md section 5's
        # rollback text -- "the worst failure this system has").
        verify_subject_key_naming_scheme_version()
        vault_client = resolve_vault_client()
        verify_vault_convergent_encryption_at_startup(vault_client)
        subject_key_naming_key = resolve_subject_key_naming_key(domain_pack)

    return DomainPackStartupContext(
        taxonomy=taxonomy,
        policy=policy,
        recognizers=recognizers,
        redaction_benchmarks=redaction_benchmarks,
        recognizer_set_hash_value=recognizer_set_hash_value,
        identifiers=identifiers,
        hmac_key=hmac_key,
        uses_reversible_encrypt=uses_reversible_encrypt,
        vault_client=vault_client,
        subject_key_naming_key=subject_key_naming_key,
    )


def run_pipeline(
    *,
    source: Source,
    domain_pack: str,
    domains_root: Path,
    sink_factory: Callable[[list[Field]], Sink],
    sink_format: str,
    sink_options: dict[str, object],
    manifest_destination: Path,
    reference_date: dt.date,
    max_quarantine_rate: float = 0.5,
    force: bool = False,
    force_reason: str | None = None,
    operator: str | None = None,
    redaction_benchmarks_path: Path = _DEFAULT_REDACTION_BENCHMARKS_PATH,
    audit_log_destination: Path | None = None,
    run_id: str | None = None,
) -> RunManifest:
    """Thin wrapper: resolves run_id (generating one if the caller didn't
    supply one -- every existing call site keeps working unchanged) and
    wraps the entire run in bound_run_id() so any log line emitted
    anywhere during this run -- by this module in the future, by a
    caller, by a nested call -- carries the right run_id and nothing
    else's, including under a reused-thread executor (PHASE_6_PLAN.md
    section 1.2, docs/adr/0032). A caller that ALSO wraps its own
    pre/post logging in bound_run_id(run_id) with the SAME value (cli.py's
    run_cmd does) gets one continuous, correctly-scoped binding across
    the whole request, not just the part inside this function.
    """
    resolved_run_id = run_id if run_id is not None else str(uuid.uuid4())
    with bound_run_id(resolved_run_id):
        return _run_pipeline(
            source=source,
            domain_pack=domain_pack,
            domains_root=domains_root,
            sink_factory=sink_factory,
            sink_format=sink_format,
            sink_options=sink_options,
            manifest_destination=manifest_destination,
            reference_date=reference_date,
            max_quarantine_rate=max_quarantine_rate,
            force=force,
            force_reason=force_reason,
            operator=operator,
            redaction_benchmarks_path=redaction_benchmarks_path,
            audit_log_destination=audit_log_destination,
            run_id=resolved_run_id,
        )


def _run_pipeline(
    *,
    source: Source,
    domain_pack: str,
    domains_root: Path,
    sink_factory: Callable[[list[Field]], Sink],
    sink_format: str,
    sink_options: dict[str, object],
    manifest_destination: Path,
    reference_date: dt.date,
    max_quarantine_rate: float,
    force: bool,
    force_reason: str | None,
    operator: str | None,
    redaction_benchmarks_path: Path,
    audit_log_destination: Path | None,
    run_id: str,
) -> RunManifest:
    started_at = dt.datetime.now(dt.UTC)

    # --- 1/1a. Startup validation: systemic failures abort with zero
    # output, before any data is read. Extracted to
    # validate_domain_pack_startup() (docs/adr/0034) so a FastAPI /ready
    # check (Step 5) can run the identical validation per served domain
    # pack without a second, drift-prone copy of this logic.
    pack_dir = domains_root / domain_pack
    ctx = validate_domain_pack_startup(
        domain_pack, domains_root=domains_root, redaction_benchmarks_path=redaction_benchmarks_path
    )
    taxonomy = ctx.taxonomy
    policy = ctx.policy
    recognizers = ctx.recognizers
    redaction_benchmarks = ctx.redaction_benchmarks
    recognizer_set_hash_value = ctx.recognizer_set_hash_value
    identifiers = ctx.identifiers
    hmac_key = ctx.hmac_key
    uses_reversible_encrypt = ctx.uses_reversible_encrypt
    vault_client = ctx.vault_client
    subject_key_naming_key = ctx.subject_key_naming_key

    # --- 1b. Optional column-name normalisation (domains/<pack>/column_aliases.yaml),
    # before any classification -- see io/sources/aliasing.py.
    source, column_renames = apply_column_aliases(
        source, domains_root=domains_root, domain_pack=domain_pack
    )

    # --- 2. Classify.
    classifier = TaxonomyClassifier(taxonomy, taxonomy_path=str(pack_dir / "taxonomy.yaml"))
    fields = source.read_schema()
    classifications = classifier.classify(fields)

    # --- 3. Prohibited-field check: abort before source.read().
    # Checks the full categories set, not just categories[0] -- a
    # prohibited field must abort the run regardless of what else it was
    # also classified as (union_group), never only when PROHIBITED
    # happens to be first.
    prohibited = [c.field_name for c in classifications if Category.PROHIBITED in c.categories]
    if prohibited:
        raise ProhibitedFieldError(fields=prohibited)

    # output_allowlist: entries matching no field in THIS run's data --
    # recorded, not fatal (same pattern as suppress_rare_skipped_rules), so
    # a typo doesn't silently drop a column with no trace.
    allowlist_entries_unmatched: list[str] = []
    if policy.output_allowlist is not None:
        actual_field_names = {f.name for f in fields}
        allowlist_entries_unmatched = sorted(
            entry for entry in policy.output_allowlist if entry not in actual_field_names
        )

    # --- 4. Build the lazy computation graph. No collect() yet.
    data = source.read()
    fields_by_name = {f.name: f for f in fields}

    # Capture the RAW subject id, before the loop below can overwrite
    # policy.subject_id_field's own output column with whatever action
    # that field itself resolves to -- every reversible_encrypt column
    # routes off this sidecar, never off the (possibly since-transformed)
    # visible column (docs/adr/0027, module-level _SUBJECT_ID_RAW_COLUMN
    # docstring). A pack whose policy declares subject_id_field but whose
    # THIS-RUN data doesn't actually contain that field is a config/data
    # mismatch that must abort now -- there is no way to route any row
    # without it, and failing here is far clearer than the ColumnNotFound
    # error the transform would otherwise raise deep inside collect().
    if uses_reversible_encrypt:
        assert (
            policy.subject_id_field is not None
        )  # guaranteed by policy/validator.py  # noqa: claim-reviewed
        if policy.subject_id_field not in fields_by_name:
            raise PolicyError(
                reason=(
                    f"policy.subject_id_field {policy.subject_id_field!r} is not a field "
                    "present in this run's data -- reversible_encrypt cannot route any row"
                )
            )
        data = data.with_columns(pl.col(policy.subject_id_field).alias(_SUBJECT_ID_RAW_COLUMN))

    resolved_actions: dict[str, str] = {}
    resolved_configs: dict[str, dict[str, object]] = {}
    resolved_by_map: dict[str, str] = {}
    justification_map: dict[str, Justification | None] = {}
    suppressed_columns: list[str] = []
    columns_dropped_by_allowlist: list[str] = []

    for classification in classifications:
        field = fields_by_name[classification.field_name]

        if field.dtype == FieldDType.UNKNOWN:
            # Defensive guard: a nested/composite value the engine cannot
            # interpret as a scalar. Fail closed rather than silently
            # stringifying it (CLAUDE.md's field-shapes-not-supported list).
            action = "suppress_column"
            base_config: dict[str, object] = {}
            resolved_by = _UNKNOWN_DTYPE_RESOLVED_BY
            justification: Justification | None = None
        else:
            level, resolved_by, justification = resolve_action(classification, policy)
            action = level.action
            base_config = dict(level.config)

        # output_allowlist (data minimisation): a field that resolved to a
        # REAL action is forced to suppress_column anyway if it isn't on
        # the allowlist -- tracked separately (columns_dropped_by_
        # allowlist) so the manifest can tell "no safe transform" apart
        # from "not needed by this recipient". A field already
        # suppress_column'd for its own reasons isn't double-counted here.
        if (
            policy.output_allowlist is not None
            and action != "suppress_column"
            and classification.field_name not in policy.output_allowlist
        ):
            action = "suppress_column"
            base_config = {}
            columns_dropped_by_allowlist.append(classification.field_name)

        # runtime_config is what the transform actually runs with (may
        # include the HMAC key); base_config is what the manifest records
        # -- these must stay separate, or the key would leak into the
        # manifest (CLAUDE.md section 12: "never the key").
        runtime_config = dict(base_config)
        runtime_config["reference_date"] = reference_date
        runtime_config["identifiers"] = identifiers
        if action == "redact_free_text":
            runtime_config["recognizers"] = recognizers
        if action == "pseudonymise":
            runtime_config["key"] = hmac_key
        if action == "reversible_encrypt":
            # guaranteed non-None by uses_reversible_encrypt above, which  # noqa: claim-reviewed
            # is exactly "some ladder resolves to reversible_encrypt" --
            # the same condition that gates this branch being reached.
            assert vault_client is not None
            assert subject_key_naming_key is not None
            runtime_config["client"] = vault_client
            runtime_config["naming_key"] = subject_key_naming_key
            runtime_config["subject_id_column"] = _SUBJECT_ID_RAW_COLUMN

        transform = get_transform(action)
        data = transform.apply(data, classifications=[classification], config=runtime_config)

        resolved_actions[classification.field_name] = action
        resolved_configs[classification.field_name] = base_config
        resolved_by_map[classification.field_name] = resolved_by
        justification_map[classification.field_name] = justification
        if action == "suppress_column":
            suppressed_columns.append(classification.field_name)

    # --- 5. Collect once, tally quarantines, strip sidecars.
    collected = data.collect()
    input_row_count = collected.height

    column_outcomes: list[ColumnOutcome] = []
    for classification in classifications:
        field_name = classification.field_name
        action = resolved_actions[field_name]
        if action == "suppress_column":
            continue

        quarantine_col = quarantine_column_name(field_name)
        quarantined_count = 0
        quarantine_reasons: dict[str, int] = {}
        if action in _QUARANTINE_CAPABLE_ACTIONS and quarantine_col in collected.columns:
            sidecar = collected[quarantine_col]
            quarantined_count = int(sidecar.len() - sidecar.null_count())
            if quarantined_count:
                vc = sidecar.drop_nulls().value_counts()
                quarantine_reasons = dict(
                    zip(vc[vc.columns[0]].to_list(), vc[vc.columns[1]].to_list(), strict=True)
                )
            if input_row_count:
                rate = quarantined_count / input_row_count
                if rate > max_quarantine_rate:
                    raise QuarantineRateExceededError(
                        field_name=field_name,
                        quarantined=quarantined_count,
                        total=input_row_count,
                        threshold=max_quarantine_rate,
                    )

        null_count = int(collected[field_name].null_count())
        column_outcomes.append(
            ColumnOutcome(
                field_name=field_name,
                categories=[c.value for c in classification.categories],
                matched_rules=classification.matched_rules,
                resolved_by=resolved_by_map[field_name],
                justification=justification_map[field_name],
                action=action,
                config=resolved_configs[field_name],
                null_count=null_count,
                quarantined_count=quarantined_count,
                quarantine_reasons=quarantine_reasons,
            )
        )

    sidecar_columns = [quarantine_column_name(c.field_name) for c in classifications]
    sidecar_columns.append(_SUBJECT_ID_RAW_COLUMN)
    collected = collected.drop([c for c in sidecar_columns if c in collected.columns])

    # --- 6. suppress_rare, if configured -- on already-generalised quasi-identifiers.
    # Uses whichever configured quasi_id_rules actually resolved to a
    # present field in THIS run's data; a rule that didn't (a different
    # input schema, a field that got suppress_column'd, OR a field
    # allowlisted out -- output_allowlist and suppress_rare interact
    # exactly this way, docs/adr/0015) is skipped, not fatal -- see
    # _resolve_quasi_id_field_names.
    suppression_report: SuppressionReport | None = None
    quasi_ids, suppress_rare_skipped_rules = (
        _resolve_quasi_id_field_names(
            policy.suppress_rare.quasi_id_rules, classifications, suppressed_columns
        )
        if policy.suppress_rare is not None
        else ([], [])
    )
    if quasi_ids:
        assert policy.suppress_rare is not None
        result_lazy, suppression_report = suppress_rare(
            collected.lazy(),
            quasi_ids=quasi_ids,
            k=policy.suppress_rare.k,
            strategy=policy.suppress_rare.strategy,
        )
        collected = result_lazy.collect()

    output_row_count = collected.height

    # --- 7. Validate: run every enabled check over the FINAL released
    # frame (after suppress_rare), score, gate. The quasi-identifier set
    # is derived from classification provenance intersected with columns
    # actually present in `collected` -- never inferred (PHASE_3_PLAN.md
    # section 4.1). `collected` never holds a suppress_column'd field to
    # begin with (SuppressColumnTransform already dropped it in step 4),
    # so no extra filtering against suppressed_columns is needed here.
    any_quasi_identifiers_declared = any(
        r.category == Category.QUASI_IDENTIFIER for r in taxonomy.rules
    )
    quasi_identifiers = sorted(
        {c.field_name for c in classifications if Category.QUASI_IDENTIFIER in c.categories}
        & set(collected.columns)
    )
    # PHASE_7_PLAN.md section 4: l_diversity's sensitive-attribute set,
    # resolved from classification provenance exactly like
    # quasi_identifiers above -- never inferred (decision 5's "from
    # classification, never inference" instinct, extended to this check).
    any_sensitive_attributes_declared = any(
        r.category == Category.SENSITIVE_ATTRIBUTE for r in taxonomy.rules
    )
    sensitive_attributes = sorted(
        {c.field_name for c in classifications if Category.SENSITIVE_ATTRIBUTE in c.categories}
        & set(collected.columns)
    )

    check_results: list[CheckResult] = []
    weights: dict[str, float] = {}
    for name, check_cfg in policy.validation.checks.items():
        if not check_cfg.enabled:
            continue
        # guaranteed by policy/validator.py at startup  # noqa: claim-reviewed
        assert check_cfg.weight is not None
        weights[name] = check_cfg.weight
        check = get_check(name)
        check_results.append(
            check.run(
                collected.lazy(),
                quasi_identifiers=quasi_identifiers,
                config=_check_config(
                    name,
                    policy,
                    any_quasi_identifiers_declared=any_quasi_identifiers_declared,
                    sensitive_attributes=sensitive_attributes,
                    any_sensitive_attributes_declared=any_sensitive_attributes_declared,
                ),
            )
        )

    composite = compute_composite_score(check_results, weights=weights)
    decision_at = dt.datetime.now(dt.UTC)
    gate_result = apply_gate(
        composite,
        thresholds=policy.validation.thresholds,
        force=force,
        force_reason=force_reason,
        operator=operator,
        now=decision_at,
    )

    # Decision 14 (PHASE_3_PLAN.md section 5.4): recorded, never scored --
    # every check above measures quasi-identifier linkage only, so a
    # released direct identifier (e.g. a national ID a policy
    # routes to passthrough) would otherwise be invisible to the gate
    # entirely. output_allowlist is already folded in here, since a
    # field forced to suppress_column by the allowlist has that as its
    # resolved_actions entry.
    direct_identifiers_released = sorted(
        c.field_name
        for c in classifications
        if Category.DIRECT_IDENTIFIER in c.categories
        and resolved_actions[c.field_name] not in _ACTIONS_THAT_PROTECT_A_DIRECT_IDENTIFIER
    )

    # PHASE_4_PLAN.md section 8, Step 7: which columns were actually
    # redacted, and which distinct benchmark lookup(s) authorised that --
    # find_benchmark_entry is guaranteed to find a match here, because  # noqa: claim-reviewed
    # validate_policy_against_taxonomy (step 1) already aborted the run if
    # any redact_free_text ladder had none.
    free_text_columns_released = sorted(
        field_name
        for field_name, action in resolved_actions.items()
        if action == "redact_free_text"
    )
    redaction_benchmarks_consulted: list[RedactionBenchmarkInfo] = []
    _seen_benchmark_keys: set[tuple[str, str, float, str]] = set()
    for field_name in free_text_columns_released:
        config = resolved_configs[field_name]
        # numeric, guaranteed by startup validation  # noqa: claim-reviewed
        threshold = float(config["threshold"])  # type: ignore[arg-type]
        model_name = str(config.get("model_name", DEFAULT_MODEL_NAME))
        model_version = str(config.get("model_version", DEFAULT_MODEL_VERSION))
        key = (model_name, model_version, threshold, recognizer_set_hash_value)
        if key in _seen_benchmark_keys:
            continue
        _seen_benchmark_keys.add(key)
        entry = find_benchmark_entry(
            redaction_benchmarks,
            model_name=model_name,
            model_version=model_version,
            threshold=threshold,
            recognizer_set_hash_value=recognizer_set_hash_value,
        )
        # guaranteed by validate_policy_against_taxonomy above  # noqa: claim-reviewed
        assert entry is not None
        redaction_benchmarks_consulted.append(
            RedactionBenchmarkInfo(
                model_name=model_name,
                model_version=model_version,
                threshold=threshold,
                recognizer_set_hash=recognizer_set_hash_value,
                overall_recall=entry.overall.recall,
            )
        )

    # PHASE_5_PLAN.md section 4's gate-blind-spot note: which columns
    # were actually reversible_encrypt'd, and the naming-key env var
    # identifier that authorised routing them -- present iff the list is
    # non-empty (manifest.py's own validator enforces this).
    reversible_tokens_released = sorted(
        field_name
        for field_name, action in resolved_actions.items()
        if action == "reversible_encrypt"
    )
    subject_key_naming_key_identifier = (
        subject_key_naming_key_env_var(domain_pack) if reversible_tokens_released else None
    )

    # --- 8. Write, only if the gate approved. HOLD/BLOCK: no sink call at all.
    if gate_result.gate_decision == GateDecision.APPROVE:
        output_fields: list[Field] = []
        for field in sorted(fields, key=lambda f: f.position):
            if field.name in suppressed_columns:
                continue
            action = resolved_actions[field.name]
            dtype = FieldDType.STRING if action in _STRING_OUTPUT_ACTIONS else field.dtype
            output_fields.append(Field(name=field.name, dtype=dtype, position=field.position))

        sink = sink_factory(output_fields)
        sink.write(collected.lazy(), run_id=run_id)

    # --- 9. Manifest, written atomically. On HOLD/BLOCK this is the run's
    # only artefact -- a blocked run is the single most important run to
    # be able to audit later (docs/adr/0019), a deliberate, stated
    # exception to "outputs together or not at all."
    finished_at = dt.datetime.now(dt.UTC)
    manifest = RunManifest(
        run_id=run_id,
        domain_pack=domain_pack,
        domain_pack_version=taxonomy.version,
        policy_version=policy.version,
        key_identifier=f"PRIVACY_ENGINE_HMAC_KEY__{domain_pack.upper()}",
        input_source=source.source_id,
        input_row_count=input_row_count,
        output_row_count=output_row_count,
        reference_date=reference_date,
        sink_format=sink_format,
        sink_options=sink_options,
        column_renames=column_renames,
        columns=sorted(column_outcomes, key=lambda c: c.field_name),
        columns_suppressed=sorted(suppressed_columns),
        columns_suppressed_reasons={
            # For an allowlist drop, resolved_by names the rule that would
            # otherwise have applied, which is not why the column is gone.
            name: "output_allowlist"
            if name in columns_dropped_by_allowlist
            else resolved_by_map[name]
            for name in sorted(suppressed_columns)
        },
        columns_dropped_by_allowlist=sorted(columns_dropped_by_allowlist),
        allowlist_entries_unmatched=allowlist_entries_unmatched,
        suppression=suppression_report,
        suppress_rare_skipped_rules=sorted(suppress_rare_skipped_rules),
        validation=ValidationReport(checks=sorted(check_results, key=lambda r: r.name)),
        composite_score=composite.composite_score,
        risk_level=gate_result.risk_level,
        gate_decision=gate_result.gate_decision,
        gate_override=gate_result.gate_override,
        weights_renormalised=composite.weights_renormalised,
        checks_not_configured=composite.checks_not_configured,
        direct_identifiers_released=direct_identifiers_released,
        free_text_columns_released=free_text_columns_released,
        redaction_benchmarks_consulted=redaction_benchmarks_consulted,
        reversible_tokens_released=reversible_tokens_released,
        subject_key_naming_key_identifier=subject_key_naming_key_identifier,
        started_at=started_at,
        finished_at=finished_at,
    )
    write_manifest_atomically(manifest, destination=manifest_destination)

    # --- 10. Audit trail: one entry per run that reached a manifest
    # (approve, hold, or block) -- correlated with the manifest by run_id,
    # never a filesystem path (docs/adr/0030). A run that aborted before
    # any manifest was written (systemic failure, quarantine-rate-
    # exceeded) has no audit entry either, matching the manifest's own
    # presence exactly -- the two artefacts must never drift apart on
    # which runs they cover.
    if audit_log_destination is not None:
        write_audit_entry(
            RunCompletedAuditEntry(
                recorded_at=finished_at,
                run_id=run_id,
                operator=gate_result.gate_override.operator
                if gate_result.gate_override is not None
                else None,
                payload=RunCompletedPayload(
                    domain_pack=domain_pack,
                    gate_decision=gate_result.gate_decision.value,
                    risk_level=gate_result.risk_level.value
                    if gate_result.risk_level is not None
                    else None,
                    input_row_count=input_row_count,
                    output_row_count=output_row_count,
                    started_at=started_at,
                    finished_at=finished_at,
                ),
            ),
            destination=audit_log_destination,
        )

    return manifest


def _check_config(
    name: str,
    policy: Policy,
    *,
    any_quasi_identifiers_declared: bool,
    sensitive_attributes: list[str],
    any_sensitive_attributes_declared: bool,
) -> dict[str, object]:
    """Per-check config dict for Check.run() -- every check reads
    'any_quasi_identifiers_declared' (validate/group_sizes.py's
    degenerate-state distinction); k_anonymity additionally reads 'k'
    (validation.k, falling back to suppress_rare.k, resolved HERE rather
    than inside the check itself -- k_anonymity.py stays a pure function
    of its config, oblivious to where the value came from); journalist_
    risk additionally reads 'population_size' (validation.population_size,
    None meaning NOT_CONFIGURED -- never a default); l_diversity
    additionally reads 'l' (validation.l_threshold, no suppress_rare-style
    fallback), 'sensitive_attributes', and
    'any_sensitive_attributes_declared' (PHASE_7_PLAN.md section 4,
    resolved by the caller exactly like quasi_identifiers is)."""
    config: dict[str, object] = {"any_quasi_identifiers_declared": any_quasi_identifiers_declared}
    if name == "k_anonymity":
        k = policy.validation.k
        if k is None and policy.suppress_rare is not None:
            k = policy.suppress_rare.k
        config["k"] = k
    elif name == "journalist_risk":
        config["population_size"] = policy.validation.population_size
    elif name == "l_diversity":
        config["l"] = policy.validation.l_threshold
        config["sensitive_attributes"] = sensitive_attributes
        config["any_sensitive_attributes_declared"] = any_sensitive_attributes_declared
    return config


def _resolve_quasi_id_field_names(
    quasi_id_rules: list[str],
    classifications: list[Classification],
    suppressed_columns: list[str],
) -> tuple[list[str], list[str]]:
    """Resolves each configured quasi_id_rules entry to the field name(s)
    that rule actually matched in THIS run's data.

    Different input files legitimately have different schemas -- the same
    domain pack may see a source with a date-of-birth column and, next
    week, one without it. A configured rule that matched no field, or
    whose only match was itself suppress_column'd (including via
    output_allowlist), is SKIPPED rather than aborting the whole run:
    suppress_rare groups on whatever configured quasi-identifiers are
    actually present, the same way column-level transform routing already
    only acts on fields that are actually there. Every skip is still
    returned, never silent -- the caller records it on the manifest and
    the CLI prints it, so a materially weaker k-anonymity grouping (fewer
    quasi-identifiers than configured) is always visible, even though it's
    no longer fatal.

    Returns (field_names, skipped_rule_ids).
    """
    rule_to_fields: dict[str, list[str]] = {}
    for c in classifications:
        # Every matched rule, not just the first -- a field matched via
        # union_group can satisfy more than one quasi_id_rules entry.
        for matched_rule in c.matched_rules:
            rule_to_fields.setdefault(matched_rule, []).append(c.field_name)

    field_names: list[str] = []
    skipped_rule_ids: list[str] = []
    for rule_id in quasi_id_rules:
        matches = rule_to_fields.get(rule_id, [])
        present = [f for f in matches if f not in suppressed_columns]
        if not present:
            skipped_rule_ids.append(rule_id)
            continue
        field_names.extend(present)
    return field_names, skipped_rule_ids
