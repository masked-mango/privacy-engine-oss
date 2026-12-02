"""The `classify`, `run`, `detokenise`, `rotate-subject-key`,
`erase-subject`, and `generate-synthetic` commands.

`classify`: source -> classify -> report. Only calls Source.read_schema(),
never Source.read()/.collect() -- classification never materializes a row
of data (see core/types.py's Source docstring).

`run`: source -> classify -> transform -> write + manifest, end to end,
via orchestrator.run_pipeline().

`detokenise`: the DSAR access-request primitive, a thin wrapper over
vault/detokenise.py -- audit-before-decrypt, always (PHASE_5_PLAN.md
section 1.3, docs/adr/0028). Deliberately does not read or filter a
whole output file: it takes explicit ciphertext string(s) a caller
already has (from a prior `run`'s output) and returns the plaintext for
one subject/field at a time. Scanning a file for "this subject's rows"
is a separate, not-yet-built concern -- see docs/adr/0028.

`rotate-subject-key`: proactive security hygiene for one subject's Vault
key, a thin wrapper over vault/erasure.py's rotate_subject_key --
distinct from `detokenise` in that it never discloses any subject's data,
so it needs no operator identity or audit log (docs/adr/0029).

`erase-subject`: genuine, backup-surviving cryptographic erasure for one
subject, a thin wrapper over vault/erasure.py's erase_subject_with_audit
-- audit-before-erase, always, mirroring `detokenise`'s discipline
(docs/adr/0038). Irreversible.  # noqa: claim-reviewed

`generate-synthetic`: Faker-driven synthetic fixture generation for one
domain pack's own declared `fixtures.yaml`, a thin wrapper over
synth/generator.py -- non-prod only, never reads real data
(PHASE_7_PLAN.md section 1, docs/adr/0039).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import uuid
from pathlib import Path
from typing import Annotated

import structlog
import typer

from privacy_engine.classify.classifier import TaxonomyClassifier
from privacy_engine.classify.taxonomy import load_taxonomy
from privacy_engine.config.keys import resolve_subject_key_naming_key
from privacy_engine.config.loader import resolve_settings
from privacy_engine.core.errors import PrivacyEngineError
from privacy_engine.core.models import Category, CheckResult, Classification, Field
from privacy_engine.core.types import Sink, Source
from privacy_engine.io.sinks.csv import CsvSink
from privacy_engine.io.sinks.parquet import ParquetSink
from privacy_engine.io.sources._database_config import load_database_source_config
from privacy_engine.io.sources.aliasing import apply_column_aliases
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.io.sources.database import DatabaseSource
from privacy_engine.io.sources.parquet import ParquetSource
from privacy_engine.manifest import RunManifest
from privacy_engine.observability.logging import bound_run_id, configure_logging
from privacy_engine.observability.metrics import (
    failure_kind_for,
    record_failure,
    record_run_outcome,
)
from privacy_engine.orchestrator import run_pipeline
from privacy_engine.synth.config import load_fixtures_config
from privacy_engine.synth.generator import generate_synthetic_dataset
from privacy_engine.validate.models import GateDecision
from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.detokenise import detokenise
from privacy_engine.vault.erasure import erase_subject_with_audit, rotate_subject_key
from privacy_engine.vault.subject_keys import (
    derive_subject_key_name,
    verify_subject_key_naming_scheme_version,
)

app = typer.Typer(add_completion=False, no_args_is_help=True)

_OPERATOR_ENV_VAR = "PRIVACY_ENGINE_OPERATOR"
"""Read directly from the environment, never through Settings' generic
file/env/CLI precedence chain -- unlike ordinary config, an operator
identity must never be settable from a --config file (that would let a
committed file silently "pre-authorise" every future override) and must
never fall back to $USER, getpass.getuser(), or a hostname (docs/adr/
0019: an auto-derived identity looks like accountability in the audit
trail while recording whoever happened to run the process)."""

_GATE_NOT_APPROVED_EXIT_CODE = 2
"""Distinct from 1 (a genuine PrivacyEngineError/exception) -- a HOLD or
BLOCK is not a crash, it is the engine doing its job, but a caller
(script or CI) that only checks "did this exit 0" must still be able to
tell "ran and wrote data" apart from "ran and refused to write data.\""""

_QUARANTINE_REASON_MESSAGES: dict[str, str] = {
    "unparseable_dob": "value is not in the expected date format",
    "future_dob": "date of birth is in the future",
    "implausible_age": "implied age is implausible",
    "out_of_range": "value is outside the configured range",
    "malformed_structured_code": "value does not match the expected code format",
    "unparseable_date": "value is not in the expected date format",
    "date_out_of_configured_range": "date is outside the configured range",
}
"""Plain-language text for quarantine reason codes (transforms/generalise.
py's ValueLevelError reason_code values), used only for the CLI's printed
summary -- the manifest itself keeps the raw reason code, since that's
the stable, machine-readable field."""


# An explicit callback, even an empty one, is required here: Typer silently
# collapses a Typer() app into its single registered command when there is
# only one -- e.g. `privacy-engine --input-path ...` would work but
# `privacy-engine classify --input-path ...` would be rejected as an
# "unexpected extra argument". Registering this callback keeps `classify`
# an explicit subcommand, which is what the README and PHASE_BRIEFS.md
# document, and what later phases' additional commands (e.g. Phase 1's
# `run`) will need anyway.
@app.callback()
def _main() -> None:
    """Privacy Engine: classify, transform, validate, and gate sensitive data."""


def _build_source(input_format: str, path: Path) -> Source:
    if input_format == "csv":
        return CsvSource(path)
    if input_format == "database":
        # path is a database-source config file (PHASE_7_PLAN.md section 3,
        # docs/adr/0040), never a data file -- structured config only, so
        # the query DatabaseSource builds is never arbitrary SQL a caller
        # supplied.
        return DatabaseSource(load_database_source_config(path))
    return ParquetSource(path)


def _category_counts(classifications: list[Classification]) -> dict[str, int]:
    # A field carrying more than one category (classify/matcher.py's
    # union_group) is counted under EVERY category it carries, not just
    # categories[0] -- otherwise the summary would silently undercount
    # exactly the fields the union mechanism exists to flag.
    counts: dict[str, int] = {}
    for c in classifications:
        for category in c.categories:
            counts[category.value] = counts.get(category.value, 0) + 1
    return counts


def _print_text_report(
    *,
    run_id: uuid.UUID,
    source_id: str,
    input_format: str,
    domain_pack: str,
    fields: list[Field],
    classifications: list[Classification],
    column_renames: dict[str, str],
) -> None:
    typer.echo("Privacy Engine — Classification Report")
    typer.echo(f"run_id: {run_id}")
    typer.echo(f"source: {source_id} ({input_format})")
    typer.echo(f"domain_pack: {domain_pack}")
    typer.echo(f"fields classified: {len(fields)}")
    if column_renames:
        renamed = ", ".join(f"{old}->{new}" for old, new in sorted(column_renames.items()))
        typer.echo(f"columns renamed: {len(column_renames)} ({renamed})")
    typer.echo("")

    by_name = {field.name: field for field in fields}
    header = f"{'FIELD':<24}{'DTYPE':<12}{'CATEGORY':<28}{'RULE':<36}{'PATTERN'}"
    typer.echo(header)
    typer.echo("-" * len(header))
    for c in classifications:
        field = by_name[c.field_name]
        # Every matched rule/pattern is shown, comma-joined -- a
        # union_group field genuinely carries more than one, and showing
        # only the first would hide exactly what union_group exists to
        # surface.
        rule = ",".join(c.matched_rules) or "—"
        pattern = ",".join(c.matched_patterns) or "—"
        category_label = ",".join(cat.value for cat in c.categories)
        typer.echo(
            f"{c.field_name:<24}{field.dtype.value:<12}{category_label:<28}{rule:<36}{pattern}"
        )

    typer.echo("")
    counts = _category_counts(classifications)
    summary = ", ".join(f"{count} {name}" for name, count in sorted(counts.items()))
    typer.echo(f"Summary: {summary}")

    unclassified_count = counts.get(Category.UNCLASSIFIED.value, 0)
    if unclassified_count:
        typer.echo(
            f"WARNING: {unclassified_count} field(s) unclassified -- treated as "
            "sensitive under fail-closed policy."
        )


def _print_json_report(
    *,
    run_id: uuid.UUID,
    source_id: str,
    input_format: str,
    domain_pack: str,
    fields: list[Field],
    classifications: list[Classification],
    column_renames: dict[str, str],
) -> None:
    by_name = {field.name: field for field in fields}
    payload = {
        "run_id": str(run_id),
        "source": source_id,
        "input_format": input_format,
        "domain_pack": domain_pack,
        "column_renames": column_renames,
        "classifications": [
            {
                "field_name": c.field_name,
                "dtype": by_name[c.field_name].dtype.value,
                "position": by_name[c.field_name].position,
                "categories": [category.value for category in c.categories],
                "matched_rules": c.matched_rules,
                "matched_patterns": c.matched_patterns,
                "confidence": c.confidence,
            }
            for c in classifications
        ],
        "summary": _category_counts(classifications),
    }
    typer.echo(json.dumps(payload, indent=2))


@app.command("classify")
def classify_cmd(
    input_path: Annotated[
        Path | None, typer.Option("--input-path", help="Path to the source data file")
    ] = None,
    input_format: Annotated[
        str | None, typer.Option("--input-format", help="'csv', 'parquet', or 'database'")
    ] = None,
    domain_pack: Annotated[
        str | None,
        typer.Option("--domain-pack", help="Name of the domains/<pack> directory"),
    ] = None,
    domains_root: Annotated[
        Path | None,
        typer.Option("--domains-root", help="Root directory containing domain packs"),
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="Optional YAML config file")
    ] = None,
    output_format: Annotated[
        str, typer.Option("--output-format", help="'text' or 'json'")
    ] = "text",
    log_level: Annotated[str | None, typer.Option("--log-level")] = None,
) -> None:
    """Classify every column of a source against a domain pack's taxonomy."""
    if output_format not in ("text", "json"):
        typer.echo(
            f"error: --output-format must be 'text' or 'json', got {output_format!r}", err=True
        )
        raise typer.Exit(code=1)

    # Only options the user actually typed are forwarded as overrides --
    # typer's filled-in defaults (None here) must never be treated as
    # explicit CLI overrides, or they would wrongly outrank the env/file
    # precedence layers (see config/loader.py's documented precedence).
    cli_overrides: dict[str, object] = {}
    if input_path is not None:
        cli_overrides["input_path"] = input_path
    if input_format is not None:
        cli_overrides["input_format"] = input_format
    if domain_pack is not None:
        cli_overrides["domain_pack"] = domain_pack
    if domains_root is not None:
        cli_overrides["domains_root"] = domains_root
    if log_level is not None:
        cli_overrides["log_level"] = log_level

    try:
        settings = resolve_settings(config_file=config, cli_overrides=cli_overrides)
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    configure_logging(settings.log_level)
    run_id = uuid.uuid4()
    log = structlog.get_logger()

    with bound_run_id(str(run_id)):
        try:
            source = _build_source(settings.input_format, settings.input_path)
            source, column_renames = apply_column_aliases(
                source, domains_root=settings.domains_root, domain_pack=settings.domain_pack
            )
            fields = source.read_schema()

            taxonomy_path = settings.domains_root / settings.domain_pack / "taxonomy.yaml"
            taxonomy = load_taxonomy(taxonomy_path)
            classifier = TaxonomyClassifier(taxonomy, taxonomy_path=str(taxonomy_path))
            classifications = classifier.classify(fields)
        except PrivacyEngineError as exc:
            log.error("classify_run_failed", reason=str(exc))
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=1) from exc

        log.info(
            "classify_run_completed",
            fields_classified=len(classifications),
            source=source.source_id,
            columns_renamed=len(column_renames),
        )

    report_fn = _print_json_report if output_format == "json" else _print_text_report
    report_fn(
        run_id=run_id,
        source_id=source.source_id,
        input_format=settings.input_format,
        domain_pack=classifier.domain_pack,
        fields=fields,
        classifications=classifications,
        column_renames=column_renames,
    )


def _format_check_line(check: CheckResult) -> str:
    line = f"  {check.name}: {check.status.value}"
    if check.score is not None:
        line += f" score={check.score:.4f}"
    if check.reason_code is not None:
        line += f" reason={check.reason_code}"
    return line


def _print_validation_summary(manifest: RunManifest) -> None:
    """Printed unconditionally, at every risk level -- PHASE_3_PLAN.md
    section 6.5: the summary must state WHY, and decision 14 requires
    direct_identifiers_released to be prominent even at LOW, since a
    clean composite score says nothing about a released direct
    identifier by design (docs/adr/0018's "every check measures
    quasi-identifier linkage risk, and none of them looks at direct
    identifiers")."""
    typer.echo("")
    score = f"{manifest.composite_score:.4f}" if manifest.composite_score is not None else "n/a"
    risk_level = manifest.risk_level.value if manifest.risk_level is not None else "n/a"
    typer.echo(
        f"validation: composite_score={score} risk_level={risk_level} "
        f"gate_decision={manifest.gate_decision.value}"
    )
    if manifest.weights_renormalised:
        not_configured = ", ".join(manifest.checks_not_configured) or "none"
        typer.echo(f"  weights renormalised -- not configured: {not_configured}")
    if manifest.validation is not None:
        for check in manifest.validation.checks:
            typer.echo(_format_check_line(check))
            if check.estimator is not None:
                typer.echo(f"    estimator: {check.estimator.estimator}")
                for assumption in check.estimator.assumptions:
                    typer.echo(f"      - {assumption}")
    if manifest.direct_identifiers_released:
        typer.echo(
            "WARNING: direct identifier(s) released RAW, not scored by any check above "
            f"(see policy.yaml): {', '.join(manifest.direct_identifiers_released)}"
        )
    if manifest.free_text_columns_released:
        typer.echo(
            f"free text redacted and released: {', '.join(manifest.free_text_columns_released)}"
        )
        for b in manifest.redaction_benchmarks_consulted:
            recall = f"{b.overall_recall:.4f}" if b.overall_recall is not None else "unmeasured"
            typer.echo(
                f"  benchmark: model={b.model_name} version={b.model_version} "
                f"threshold={b.threshold} recall={recall}"
            )
    if manifest.reversible_tokens_released:
        typer.echo(
            "reversible token(s) released -- recoverable given Vault access, not scored by "
            f"any check above: {', '.join(manifest.reversible_tokens_released)} "
            f"(key: {manifest.subject_key_naming_key_identifier})"
        )
    if manifest.gate_override is not None:
        o = manifest.gate_override
        typer.echo(
            f"gate override: {o.original_decision.value} -> approve, forced by "
            f"{o.operator} at {o.forced_at.isoformat()} -- reason: {o.reason}"
        )


@app.command("run")
def run_cmd(
    input_path: Annotated[
        Path | None, typer.Option("--input-path", help="Path to the source data file")
    ] = None,
    input_format: Annotated[
        str | None, typer.Option("--input-format", help="'csv', 'parquet', or 'database'")
    ] = None,
    domain_pack: Annotated[
        str | None,
        typer.Option("--domain-pack", help="Name of the domains/<pack> directory"),
    ] = None,
    domains_root: Annotated[
        Path | None,
        typer.Option("--domains-root", help="Root directory containing domain packs"),
    ] = None,
    output_path: Annotated[
        Path | None, typer.Option("--output-path", help="Destination for the transformed output")
    ] = None,
    sink_format: Annotated[
        str | None, typer.Option("--sink-format", help="'parquet' (default) or 'csv'")
    ] = None,
    manifest_path: Annotated[
        Path | None,
        typer.Option("--manifest-path", help="Default: <output-path>.manifest.json"),
    ] = None,
    reference_date: Annotated[
        str | None,
        typer.Option("--reference-date", help="ISO date; defaults to today, resolved once here"),
    ] = None,
    max_quarantine_rate: Annotated[float | None, typer.Option("--max-quarantine-rate")] = None,
    redaction_benchmarks_path: Annotated[
        Path | None,
        typer.Option(
            "--redaction-benchmarks-path",
            help="Committed benchmark artifact for the min_redaction_recall startup check",
        ),
    ] = None,
    audit_log_path: Annotated[
        Path | None,
        typer.Option(
            "--audit-log-path",
            help="Append-only cross-run audit log (docs/adr/0030). Unset: no entry written.",
        ),
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="Optional YAML config file")
    ] = None,
    log_level: Annotated[str | None, typer.Option("--log-level")] = None,
    force: Annotated[
        bool,
        typer.Option(
            "--force", help="Override a HOLD (HIGH risk) gate decision. Never overrides BLOCK."
        ),
    ] = False,
    force_reason: Annotated[
        str | None,
        typer.Option(
            "--force-reason", help=f"Required with --force, alongside ${_OPERATOR_ENV_VAR}"
        ),
    ] = None,
) -> None:
    """Run ingest -> classify -> transform -> validate -> gate -> write (if
    approved) -> manifest, end to end."""
    # Only options the user actually typed are forwarded -- same pattern as
    # classify_cmd (ADR 0004): a typer-filled-in default must never be
    # treated as an explicit CLI override.
    cli_overrides: dict[str, object] = {}
    if input_path is not None:
        cli_overrides["input_path"] = input_path
    if input_format is not None:
        cli_overrides["input_format"] = input_format
    if domain_pack is not None:
        cli_overrides["domain_pack"] = domain_pack
    if domains_root is not None:
        cli_overrides["domains_root"] = domains_root
    if output_path is not None:
        cli_overrides["output_path"] = output_path
    if sink_format is not None:
        cli_overrides["sink_format"] = sink_format
    if manifest_path is not None:
        cli_overrides["manifest_path"] = manifest_path
    if max_quarantine_rate is not None:
        cli_overrides["max_quarantine_rate"] = max_quarantine_rate
    if redaction_benchmarks_path is not None:
        cli_overrides["redaction_benchmarks_path"] = redaction_benchmarks_path
    if audit_log_path is not None:
        cli_overrides["audit_log_path"] = audit_log_path
    if log_level is not None:
        cli_overrides["log_level"] = log_level

    try:
        settings = resolve_settings(config_file=config, cli_overrides=cli_overrides)
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if settings.output_path is None:
        typer.echo("error: --output-path is required for `run`", err=True)
        raise typer.Exit(code=1)
    assert settings.manifest_path is not None  # Settings derives this whenever output_path is set

    # reference_date is resolved ONCE, here -- the sole non-test call site
    # of the system clock in the whole codebase (CLAUDE.md section 4: no
    # now() inside transforms or validators; the entry point resolves the
    # clock once and passes it only to what declares needing it).
    if reference_date is not None:
        try:
            resolved_reference_date = dt.date.fromisoformat(reference_date)
        except ValueError as exc:
            typer.echo(f"error: --reference-date must be an ISO date: {exc}", err=True)
            raise typer.Exit(code=1) from exc
    else:
        resolved_reference_date = dt.date.today()

    configure_logging(settings.log_level)
    log = structlog.get_logger()
    run_id = str(uuid.uuid4())

    def sink_factory(fields: list[Field]) -> Sink:
        assert settings.output_path is not None
        if settings.sink_format == "csv":
            return CsvSink(settings.output_path, schema=fields)
        return ParquetSink(settings.output_path, schema=fields)

    operator = os.environ.get(_OPERATOR_ENV_VAR)

    with bound_run_id(run_id):
        try:
            source = _build_source(settings.input_format, settings.input_path)
            manifest = run_pipeline(
                source=source,
                domain_pack=settings.domain_pack,
                domains_root=settings.domains_root,
                sink_factory=sink_factory,
                sink_format=settings.sink_format,
                sink_options={"compression": "snappy"} if settings.sink_format == "parquet" else {},
                manifest_destination=settings.manifest_path,
                reference_date=resolved_reference_date,
                max_quarantine_rate=settings.max_quarantine_rate,
                force=force,
                force_reason=force_reason,
                operator=operator,
                redaction_benchmarks_path=settings.redaction_benchmarks_path,
                audit_log_destination=settings.audit_log_path,
                run_id=run_id,
            )
        except PrivacyEngineError as exc:
            record_failure(domain_pack=settings.domain_pack, failure_kind=failure_kind_for(exc))
            log.error("run_failed", reason=str(exc))
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=1) from exc

        record_run_outcome(manifest)

        log.info(
            "run_completed",
            input_row_count=manifest.input_row_count,
            output_row_count=manifest.output_row_count,
            gate_decision=manifest.gate_decision.value,
        )

    typer.echo(f"run_id: {manifest.run_id}")
    if manifest.column_renames:
        renamed = ", ".join(f"{old}->{new}" for old, new in sorted(manifest.column_renames.items()))
        typer.echo(f"columns renamed: {len(manifest.column_renames)} ({renamed})")
    typer.echo(f"rows: {manifest.input_row_count} in -> {manifest.output_row_count} out")
    if manifest.columns_suppressed:
        typer.echo(
            f"columns suppressed: {len(manifest.columns_suppressed)} "
            f"({', '.join(manifest.columns_suppressed)})"
        )
    if manifest.columns_dropped_by_allowlist:
        typer.echo(
            f"columns dropped by output_allowlist: {len(manifest.columns_dropped_by_allowlist)} "
            f"({', '.join(manifest.columns_dropped_by_allowlist)})"
        )
    if manifest.allowlist_entries_unmatched:
        typer.echo(
            "output_allowlist entries matching no field in this run, ignored: "
            + ", ".join(manifest.allowlist_entries_unmatched)
        )
    if manifest.suppress_rare_skipped_rules:
        typer.echo(
            "suppress_rare: quasi-identifier rule(s) not present in this dataset, skipped: "
            + ", ".join(manifest.suppress_rare_skipped_rules)
        )
    if manifest.suppression is not None:
        s = manifest.suppression
        typer.echo(
            f"suppress_rare: {s.rows_suppressed}/{manifest.input_row_count} rows "
            f"affected (k={s.k}, strategy={s.strategy})"
        )
    elif manifest.suppress_rare_skipped_rules:
        typer.echo(
            "suppress_rare: skipped entirely -- no configured quasi-identifier fields present"
        )
    for outcome in manifest.columns:
        if not outcome.quarantined_count:
            continue
        reasons = ", ".join(
            f"{_QUARANTINE_REASON_MESSAGES.get(code, code)} ({count})"
            for code, count in sorted(outcome.quarantine_reasons.items())
        )
        typer.echo(
            f"{outcome.field_name}: {outcome.quarantined_count} row(s) not transformed "
            f"-- {reasons}"
        )

    _print_validation_summary(manifest)

    if manifest.gate_decision == GateDecision.APPROVE:
        typer.echo(f"output: {settings.output_path} ({manifest.sink_format})")
    else:
        typer.echo(
            f"output: NOT WRITTEN -- gate decision is {manifest.gate_decision.value.upper()}"
        )
    typer.echo(f"manifest: {settings.manifest_path}")

    if manifest.gate_decision != GateDecision.APPROVE:
        raise typer.Exit(code=_GATE_NOT_APPROVED_EXIT_CODE)


@app.command("detokenise")
def detokenise_cmd(
    domain_pack: Annotated[
        str, typer.Option("--domain-pack", help="Name of the domains/<pack> directory")
    ],
    subject_id: Annotated[
        str,
        typer.Option(
            "--subject-id", help="The subject's raw identifier, as it appeared in subject_id_field"
        ),
    ],
    field_name: Annotated[
        str,
        typer.Option(
            "--field-name", help="The field this ciphertext was encrypted under (its Vault context)"
        ),
    ],
    ciphertext: Annotated[
        list[str],
        typer.Option(
            "--ciphertext", help="A reversible_encrypt ciphertext string. Repeatable for a batch."
        ),
    ],
    audit_log_path: Annotated[
        Path, typer.Option("--audit-log-path", help="Append-only detokenisation audit log file")
    ],
) -> None:
    """Recover the plaintext behind reversible_encrypt ciphertext, for one
    subject and field. Every call is audit-logged BEFORE decryption is
    attempted (PHASE_5_PLAN.md section 1.3) -- requires
    PRIVACY_ENGINE_OPERATOR to be set, and refuses closed if it is not,
    or if the audit log itself cannot be written."""
    operator = os.environ.get(_OPERATOR_ENV_VAR)
    try:
        verify_subject_key_naming_scheme_version()
        client = resolve_vault_client()
        naming_key = resolve_subject_key_naming_key(domain_pack)
        plaintexts = detokenise(
            client=client,
            naming_key=naming_key,
            subject_id=subject_id,
            field_name=field_name,
            ciphertexts=ciphertext,
            operator=operator,
            audit_log_destination=audit_log_path,
            now=dt.datetime.now(dt.UTC),
        )
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    for value in plaintexts:
        try:
            typer.echo(value.decode("utf-8"))
        except UnicodeDecodeError as exc:
            typer.echo(f"error: decrypted value was not valid UTF-8 text: {exc}", err=True)
            raise typer.Exit(code=1) from exc


@app.command("rotate-subject-key")
def rotate_subject_key_cmd(
    domain_pack: Annotated[
        str, typer.Option("--domain-pack", help="Name of the domains/<pack> directory")
    ],
    subject_id: Annotated[
        str,
        typer.Option(
            "--subject-id", help="The subject's raw identifier, as it appeared in subject_id_field"
        ),
    ],
) -> None:
    """Proactive security hygiene, NOT erasure: creates a new Vault key
    version for this subject. Every reversible_encrypt call made after
    this returns uses the new version automatically; every ciphertext
    already encrypted under an older version remains fully decryptable
    -- rotation alone never raises a version floor or trims (docs/adr/
    0029). No operator identity or audit log is required -- unlike
    `detokenise`, this command never discloses a subject's data."""
    try:
        verify_subject_key_naming_scheme_version()
        client = resolve_vault_client()
        naming_key = resolve_subject_key_naming_key(domain_pack)
        key_name = derive_subject_key_name(subject_id, key=naming_key)
        rotate_subject_key(client, key_name=key_name)
        config = client.read_key_config(name=key_name)
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"rotated: now at version {config.latest_version}")


@app.command("erase-subject")
def erase_subject_cmd(
    domain_pack: Annotated[
        str, typer.Option("--domain-pack", help="Name of the domains/<pack> directory")
    ],
    subject_id: Annotated[
        str,
        typer.Option(
            "--subject-id", help="The subject's raw identifier, as it appeared in subject_id_field"
        ),
    ],
    audit_log_path: Annotated[
        Path, typer.Option("--audit-log-path", help="Append-only erasure audit log file")
    ],
) -> None:
    """Genuine, backup-surviving cryptographic erasure of every
    reversible_encrypt ciphertext this subject was ever encrypted under
    (docs/spikes/0001, docs/adr/0025) -- cannot be undone once it
    completes, an IRREVERSIBLE operation.  # noqa: claim-reviewed
    Every call is audit-logged BEFORE the erasure is attempted
    (docs/adr/0038), the same discipline `detokenise` already enforces;
    requires PRIVACY_ENGINE_OPERATOR, never a fallback to $USER or the
    process owner. See docs/RUNBOOK.md's DSAR/erasure procedure."""
    operator = os.environ.get(_OPERATOR_ENV_VAR)
    try:
        verify_subject_key_naming_scheme_version()
        client = resolve_vault_client()
        naming_key = resolve_subject_key_naming_key(domain_pack)
        key_name = erase_subject_with_audit(
            client=client,
            naming_key=naming_key,
            subject_id=subject_id,
            operator=operator,
            audit_log_destination=audit_log_path,
            now=dt.datetime.now(dt.UTC),
        )
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"erased: {key_name}")


@app.command("generate-synthetic")
def generate_synthetic_cmd(
    domain_pack: Annotated[
        str, typer.Option("--domain-pack", help="Name of the domains/<pack> directory")
    ],
    output_path: Annotated[Path, typer.Option("--output-path", help="Destination file")],
    domains_root: Annotated[
        Path, typer.Option("--domains-root", help="Root directory containing domain packs")
    ] = Path("domains"),
    output_format: Annotated[str, typer.Option("--output-format", help="csv or parquet")] = "csv",
    row_count: Annotated[
        int | None, typer.Option("--row-count", help="Overrides fixtures.yaml's declared row_count")
    ] = None,
    seed: Annotated[
        int | None, typer.Option("--seed", help="Overrides fixtures.yaml's declared seed")
    ] = None,
) -> None:
    """Generates non-prod synthetic fixtures for `domain_pack`, driven by
    its `fixtures.yaml` (PHASE_7_PLAN.md section 1, docs/adr/0039).

    **Faker output is non-personal by construction**  # noqa: claim-reviewed
    -- pure fabrication, no real record read or supplied as input. This
    command has NO path to real data at all: it never accepts an input
    file. That claim does NOT extend to any future SDV-based generation
    path, which would train on real data and whose output is personal
    data until measured otherwise (docs/adr/0039) -- this command only
    ever does the former.
    """
    if output_format not in {"csv", "parquet"}:
        typer.echo(
            f"error: --output-format must be 'csv' or 'parquet', got {output_format!r}", err=True
        )
        raise typer.Exit(code=1)

    fixtures_path = domains_root / domain_pack / "fixtures.yaml"
    try:
        config = load_fixtures_config(fixtures_path)
        overrides: dict[str, object] = {}
        if row_count is not None:
            overrides["row_count"] = row_count
        if seed is not None:
            overrides["seed"] = seed
        if overrides:
            config = config.model_copy(update=overrides)
        df = generate_synthetic_dataset(config)
    except PrivacyEngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if output_format == "csv":
        df.write_csv(output_path)
    else:
        df.write_parquet(output_path)
    typer.echo(f"wrote {output_path} ({df.height} rows, {df.width} cols)")


if __name__ == "__main__":
    app()
