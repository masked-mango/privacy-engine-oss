import datetime as dt
import json
from pathlib import Path

import polars as pl
import pytest

from privacy_engine.core.errors import (
    ConfigurationError,
    GateOverrideRefusedError,
    PolicyError,
    ProhibitedFieldError,
    QuarantineRateExceededError,
    TaxonomyError,
)
from privacy_engine.core.models import Field, FieldDType
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.orchestrator import run_pipeline, validate_domain_pack_startup
from privacy_engine.transforms.recognizers import load_recognizers, recognizer_set_hash
from privacy_engine.transforms.redact import DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
from privacy_engine.validate.models import GateDecision

TEST_KEY = "test-key-not-a-secret-and-long-enough"


class _RecordingSink:
    """A stub Sink that records whether/how it was called, so tests can
    assert a systemic failure aborted BEFORE any write was attempted."""

    def __init__(self) -> None:
        self.write_called = False
        self.written_frame: pl.DataFrame | None = None

    @property
    def sink_id(self) -> str:
        return "recording-sink"

    def write(self, data: pl.LazyFrame, *, run_id: str) -> None:
        self.write_called = True
        self.written_frame = data.collect()


_BASE_IDENTIFIERS_YAML = "structured_codes: {}\n"


def _write_domain_pack(
    domains_root: Path, pack: str, *, taxonomy_yaml: str, policy_yaml: str
) -> None:
    (domains_root / "_base").mkdir(parents=True, exist_ok=True)
    (domains_root / "_base" / "identifiers.yaml").write_text(_BASE_IDENTIFIERS_YAML)
    pack_dir = domains_root / pack
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "taxonomy.yaml").write_text(taxonomy_yaml)
    (pack_dir / "policy.yaml").write_text(policy_yaml)


def _write_redaction_benchmark(
    path: Path, *, recognizers_path: Path | None, threshold: float
) -> None:
    """A minimal, matching entry for policy/validator.py's
    min_redaction_recall startup check (PHASE_4_PLAN.md section 0.1) --
    computes the real recognizer_set_hash for whatever recognizers.yaml
    the test wrote (or None), so the check's lookup finds this entry
    exactly the way it would a real tests/fixtures/redaction_benchmarks.json
    row. recall=1.0 satisfies any floor since these tests don't declare
    validation.min_redaction_recall at all -- only the entry's EXISTENCE
    is being exercised here, not the floor-comparison logic (that's
    test_policy_validator.py's job)."""
    pack_recognizers = load_recognizers(recognizers_path) if recognizers_path else None
    entry = {
        "pack": "test_pack",
        "model_name": DEFAULT_MODEL_NAME,
        "model_version": DEFAULT_MODEL_VERSION,
        "threshold": threshold,
        "recognizer_set_hash": recognizer_set_hash(pack_recognizers),
        "overall": {"recall": 1.0, "precision": 1.0},
        "per_entity": {},
    }
    path.write_text(json.dumps([entry]))


_SIMPLE_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: email_exact
    category: direct_identifier
    match_type: exact
    pattern: "email"
    description: "direct identifier"
  - id: dob_exact
    category: quasi_identifier
    match_type: exact
    pattern: "dob"
    description: "quasi identifier"
  - id: currency_exact
    category: non_sensitive
    match_type: exact
    pattern: "currency"
    description: "non sensitive"
"""

_SIMPLE_POLICY = """
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{action: pseudonymise, config: {token_length: 16}}]
  dob_exact:
    levels: [{action: generalise_age, config: {band_size: 10, max_plausible_age: 120}}]
  currency_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def _write_csv(path: Path, rows: dict[str, list[object]]) -> None:
    pl.DataFrame(rows).write_csv(path)


# --- validate_domain_pack_startup (docs/adr/0034): _run_pipeline's own
# steps 1/1a extracted so a future FastAPI /ready check can run the
# identical validation per domain pack. Exercised end-to-end through
# run_pipeline() by every other test in this file; these tests pin the
# standalone function's own contract directly, since api/readiness.py
# will call it without ever going through run_pipeline().
def test_validate_domain_pack_startup_returns_a_populated_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )

    ctx = validate_domain_pack_startup(
        "test_pack",
        domains_root=domains_root,
        redaction_benchmarks_path=Path("tests/fixtures/redaction_benchmarks.json"),
    )

    assert ctx.taxonomy.domain == "test_pack"
    assert ctx.policy.domain == "test_pack"
    assert ctx.hmac_key == TEST_KEY.encode("utf-8")
    assert ctx.uses_reversible_encrypt is False
    assert ctx.vault_client is None
    assert ctx.subject_key_naming_key is None


def test_validate_domain_pack_startup_raises_on_a_malformed_taxonomy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml="not: [valid, taxonomy", policy_yaml=_SIMPLE_POLICY
    )

    with pytest.raises(TaxonomyError):
        validate_domain_pack_startup(
            "test_pack",
            domains_root=domains_root,
            redaction_benchmarks_path=Path("tests/fixtures/redaction_benchmarks.json"),
        )


def test_validate_domain_pack_startup_raises_when_the_hmac_key_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", raising=False)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )

    with pytest.raises(ConfigurationError):
        validate_domain_pack_startup(
            "test_pack",
            domains_root=domains_root,
            redaction_benchmarks_path=Path("tests/fixtures/redaction_benchmarks.json"),
        )


def test_full_pipeline_runs_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "email": ["a@example.com", "b@example.com"],
            "dob": ["1990-01-01", "1985-06-15"],
            "currency": ["GBP", "USD"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert sink.written_frame is not None
    assert set(sink.written_frame.columns) == {"email", "dob", "currency"}
    assert sink.written_frame["currency"].to_list() == ["GBP", "USD"]
    assert (tmp_path / "run.manifest.json").exists()
    assert manifest.domain_pack == "test_pack"
    assert manifest.input_row_count == 2
    assert manifest.output_row_count == 2
    actions = {c.field_name: c.action for c in manifest.columns}
    assert actions == {"email": "pseudonymise", "dob": "generalise_age", "currency": "passthrough"}
    assert manifest.columns_suppressed == []


# --- run_id parameter and concurrency-safe logging (PHASE_6_PLAN.md section 1.2, docs/adr/0032) ---


def test_run_pipeline_generates_a_run_id_when_none_supplied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )
    assert manifest.run_id  # a real, non-empty generated id


def test_run_pipeline_uses_the_caller_supplied_run_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller-supplied run_id is used verbatim -- the manifest's own
    run_id, not a freshly-generated one, so a caller that binds run_id
    for its own logging (cli.py's run_cmd) sees the same value
    everywhere: its logs, the manifest, and the audit trail."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        run_id="caller-supplied-run-id",
    )
    assert manifest.run_id == "caller-supplied-run-id"


def test_run_pipeline_logs_carry_the_supplied_run_id_via_bound_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run_pipeline() wraps its own execution in bound_run_id -- any log
    line emitted anywhere during the run carries the right run_id, even
    one this test emits itself from inside a sink_factory callback the
    orchestrator invokes mid-run. Deliberately NOT
    structlog.testing.capture_logs(): it strips merge_contextvars from
    the processor chain entirely, so it cannot see a bound run_id at all
    -- verified empirically before choosing a hand-rolled capture
    processor instead, restored via try/finally so this test's structlog
    reconfiguration (a process-wide mutation) never leaks into whatever
    test runs next."""
    import structlog

    from privacy_engine.observability.logging import configure_logging

    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})

    captured: list[dict[str, object]] = []

    def _capture(
        logger: object, method_name: str, event_dict: dict[str, object]
    ) -> dict[str, object]:
        captured.append(dict(event_dict))
        return event_dict

    try:
        structlog.configure(
            processors=[structlog.contextvars.merge_contextvars, _capture],
            wrapper_class=structlog.make_filtering_bound_logger(0),
            logger_factory=structlog.ReturnLoggerFactory(),
            cache_logger_on_first_use=False,
        )
        log = structlog.get_logger()

        def sink_factory(fields: object) -> _RecordingSink:
            log.info("sink_constructed")
            return _RecordingSink()

        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=sink_factory,  # type: ignore[arg-type]
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            run_id="mid-run-logging-test",
        )
    finally:
        configure_logging()

    event = next(e for e in captured if e["event"] == "sink_constructed")
    assert event["run_id"] == "mid-run-logging-test"


# --- run_completed audit trail (PHASE_6_PLAN.md section 3, docs/adr/0030) ---


def test_no_audit_entry_written_when_destination_not_provided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """audit_log_destination defaults to None -- no audit file at all,
    not an empty one."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )
    assert not (tmp_path / "audit.jsonl").exists()


def test_audit_entry_written_on_approve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()
    audit_path = tmp_path / "audit.jsonl"

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        audit_log_destination=audit_path,
    )

    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["event_type"] == "run_completed"
    assert entry["run_id"] == manifest.run_id
    assert entry["operator"] is None
    assert entry["payload"]["domain_pack"] == "test_pack"
    assert entry["payload"]["gate_decision"] == "approve"
    assert entry["payload"]["input_row_count"] == 1
    assert entry["payload"]["output_row_count"] == 1


def test_audit_entry_written_on_block_with_no_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The audit trail covers blocked runs too -- exactly the runs an
    auditor most needs visibility into."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"dob": ["1990-01-01", "1980-01-01"]})
    sink = _RecordingSink()
    audit_path = tmp_path / "audit.jsonl"

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        audit_log_destination=audit_path,
    )

    assert manifest.gate_decision == GateDecision.BLOCK
    assert not sink.write_called
    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["payload"]["gate_decision"] == "block"


def test_audit_entry_records_the_gate_override_operator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {"dob": ["1990-01-01", "1990-01-01", "1980-01-01", "1970-01-01", "1960-01-01"]},
    )
    sink = _RecordingSink()
    audit_path = tmp_path / "audit.jsonl"

    run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        force=True,
        force_reason="urgent release, approved by DPO",
        operator="i.ema",
        audit_log_destination=audit_path,
    )

    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["operator"] == "i.ema"


def test_audit_entry_written_iff_manifest_written_not_on_systemic_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A systemic failure (no manifest at all) must also leave no audit
    entry -- the two artefacts' presence must never drift apart."""
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()
    audit_path = tmp_path / "audit.jsonl"

    # HMAC key deliberately not set -> ConfigurationError before any manifest.
    with pytest.raises(ConfigurationError):
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            audit_log_destination=audit_path,
        )
    assert not (tmp_path / "run.manifest.json").exists()
    assert not audit_path.exists()


def test_pseudonymise_handles_a_numeric_dtype_column(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for a real crash: a source may store an
    identifier-shaped field (e.g. a policy number) as an Int64 column
    rather than a string one -- reproduced against
    a claims dataset's Int64 policy_number column, which
    crashed with an unhandled TypeError from unicodedata.normalize()
    inside pseudonymise_value() before the fix in transforms/
    pseudonymise.py. Here the taxonomy's 'email' rule is reused with
    purely numeric column values to exercise the same int-through-
    map_elements path without needing new domain-pack config."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "email": [1887092825, 42],  # numeric dtype, routed to pseudonymise
            "dob": ["1990-01-01", "1985-06-15"],
            "currency": ["GBP", "USD"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.output_row_count == 2
    assert sink.written_frame is not None
    tokens = sink.written_frame["email"].to_list()
    assert all(isinstance(t, str) and len(t) == 16 for t in tokens)
    assert tokens[0] != tokens[1]


def test_missing_hmac_key_aborts_before_source_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", raising=False)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@example.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})

    class _FailIfReadSource(CsvSource):
        def read(self) -> pl.LazyFrame:
            raise AssertionError("source.read() must not be called before the key is resolved")

    sink = _RecordingSink()

    with pytest.raises(ConfigurationError):
        run_pipeline(
            source=_FailIfReadSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
        )

    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_prohibited_field_aborts_before_source_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    taxonomy = """
version: 1
domain: test_pack
rules:
  - id: cvv_exact
    category: prohibited
    match_type: exact
    pattern: "cvv"
    description: "must never be stored"
"""
    policy = """
version: 1
domain: test_pack
rules: {}
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""
    _write_domain_pack(domains_root, "test_pack", taxonomy_yaml=taxonomy, policy_yaml=policy)
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"cvv": ["123"]})

    class _FailIfReadSource(CsvSource):
        def read(self) -> pl.LazyFrame:
            raise AssertionError("source.read() must not be called for a prohibited field")

    sink = _RecordingSink()

    with pytest.raises(ProhibitedFieldError) as exc_info:
        run_pipeline(
            source=_FailIfReadSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
        )

    assert "cvv" in exc_info.value.fields
    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_quarantine_rate_exceeded_aborts_with_no_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    # 3 of 4 dobs are future dates -> quarantined; rate 0.75 > default max 0.5.
    _write_csv(
        csv_path,
        {
            "email": ["a@x.com", "b@x.com", "c@x.com", "d@x.com"],
            "dob": ["2099-01-01", "2099-01-01", "2099-01-01", "1990-01-01"],
            "currency": ["GBP", "GBP", "GBP", "GBP"],
        },
    )
    sink = _RecordingSink()

    with pytest.raises(QuarantineRateExceededError) as exc_info:
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            max_quarantine_rate=0.5,
        )

    assert exc_info.value.field_name == "dob"
    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_unknown_dtype_forced_to_suppress_column(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A field classified for pseudonymise, but whose SOURCE dtype is
    UNKNOWN (a nested/composite value the engine cannot interpret), must
    still be suppressed -- never silently stringified."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})

    class _UnknownDtypeSource(CsvSource):
        def read_schema(self) -> list[Field]:
            fields = super().read_schema()
            return [
                Field(name=f.name, dtype=FieldDType.UNKNOWN, position=f.position)
                if f.name == "email"
                else f
                for f in fields
            ]

    sink = _RecordingSink()
    manifest = run_pipeline(
        source=_UnknownDtypeSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert "email" in manifest.columns_suppressed
    assert manifest.columns_suppressed_reasons["email"] == "unknown_dtype_guard"
    assert sink.written_frame is not None
    assert "email" not in sink.written_frame.columns


_SUPPRESS_RARE_POLICY = (
    _SIMPLE_POLICY
    + """
suppress_rare:
  k: 2
  strategy: drop
  quasi_id_rules: [dob_exact]
"""
)


def test_suppress_rare_runs_as_the_final_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SUPPRESS_RARE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    # band_size=10 -> both 1990 and 1991 dobs band to "1990-1999"-ish
    # (group size 3, survives k=2); the 1950 dob is a lone group (size 1,
    # suppressed by k=2).
    _write_csv(
        csv_path,
        {
            "email": ["a@x.com", "b@x.com", "c@x.com", "d@x.com"],
            "dob": ["1990-01-01", "1991-01-01", "1992-01-01", "1950-01-01"],
            "currency": ["GBP", "GBP", "GBP", "GBP"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.suppression is not None
    assert manifest.suppression.k == 2
    assert manifest.suppression.rows_suppressed == 1
    assert manifest.output_row_count == 3
    assert sink.written_frame is not None
    assert sink.written_frame.height == 3


def test_suppress_rare_stale_quasi_id_rule_reference_is_skipped_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A quasi_id_rules entry that matched no field in THIS run's data
    (e.g. a different input schema than usual) is skipped, recorded on
    the manifest, and the run still succeeds -- not a run-aborting error.
    See the conversation that motivated this: different sources
    legitimately have different columns, and suppress_rare should group
    on whichever configured quasi-identifiers are actually present."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    config = _SIMPLE_POLICY + (
        "\nsuppress_rare:\n  k: 2\n  strategy: drop\n  quasi_id_rules: [no_such_rule]\n"
    )
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=config,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.suppress_rare_skipped_rules == ["no_such_rule"]
    assert manifest.suppression is None  # nothing left to group on -- skipped entirely
    assert manifest.output_row_count == 1


def test_suppress_rare_quasi_id_rule_pointing_at_suppressed_field_is_skipped_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """dob_exact is suppress_column'd here, but suppress_rare still
    references it as a quasi-id -- skipped and recorded, same as a rule
    matching no field at all, not a run-aborting error."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    config = """
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{action: pseudonymise, config: {token_length: 16}}]
  dob_exact:
    levels: [{action: suppress_column}]
  currency_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
suppress_rare:
  k: 2
  strategy: drop
  quasi_id_rules: [dob_exact]
"""
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=config,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.suppress_rare_skipped_rules == ["dob_exact"]
    assert manifest.suppression is None
    assert "dob" not in sink.written_frame.columns  # confirms it really was suppress_column'd


def test_suppress_rare_partial_match_groups_on_whatever_is_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two quasi_id_rules configured; only one resolves to a present
    field. suppress_rare still runs -- on the one that IS present -- and
    the other is recorded as skipped, not treated as all-or-nothing."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    config = _SIMPLE_POLICY + (
        "\nsuppress_rare:\n  k: 2\n  strategy: drop\n"
        "  quasi_id_rules: [dob_exact, no_such_rule]\n"
    )
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=config,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "email": ["a@x.com", "b@x.com", "c@x.com"],
            "dob": ["1990-01-01", "1991-01-01", "1950-01-01"],
            "currency": ["GBP", "GBP", "GBP"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.suppress_rare_skipped_rules == ["no_such_rule"]
    assert manifest.suppression is not None
    assert manifest.suppression.quasi_ids == ["dob"]


# --- reversible_encrypt orchestrator wiring (docs/adr/0027) -----------------

_REVERSIBLE_ENCRYPT_TAXONOMY = (
    _SIMPLE_TAXONOMY
    + """  - id: subject_id_exact
    category: non_sensitive
    match_type: exact
    pattern: "subject_id"
    description: "subject id"
"""
)

_REVERSIBLE_ENCRYPT_POLICY = """
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{action: reversible_encrypt}]
  dob_exact:
    levels: [{action: generalise_age, config: {band_size: 10, max_plausible_age: 120}}]
  currency_exact:
    levels: [{action: passthrough}]
  subject_id_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
subject_id_field: subject_id
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""

_NAMING_KEY = "test-key-not-a-secret-subject-naming"


def test_reversible_encrypt_end_to_end_with_fake_vault_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """orchestrator.py's reversible_encrypt wiring: the raw subject_id
    sidecar (captured before the loop, since subject_id itself resolves
    to passthrough here but could equally be transformed), Vault client
    injection, and manifest reporting -- against FakeVaultClient so this
    runs unconditionally (real-Vault coverage of the same path is
    tests/integration/test_vault_integration.py's job)."""
    from privacy_engine.vault.fake import FakeVaultClient
    from privacy_engine.vault.subject_keys import derive_subject_key_name

    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")
    fake_client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.orchestrator.resolve_vault_client", lambda: fake_client)

    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_REVERSIBLE_ENCRYPT_TAXONOMY,
        policy_yaml=_REVERSIBLE_ENCRYPT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "subject_id": ["s1", "s2"],
            "email": ["a@example.com", "b@example.com"],
            "dob": ["1990-01-01", "1985-06-15"],
            "currency": ["GBP", "USD"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert sink.written_frame is not None
    # The sidecar never reaches output.
    assert "__reversible_encrypt_subject_id_raw__" not in sink.written_frame.columns

    ciphertexts = sink.written_frame["email"].to_list()
    assert ciphertexts[0].startswith("vault:v1:")
    assert ciphertexts[0] != ciphertexts[1]

    pt1 = fake_client.decrypt_batch(
        name=derive_subject_key_name("s1", key=_NAMING_KEY.encode("utf-8")),
        ciphertexts=[ciphertexts[0]],
        context=b"email",
    )
    pt2 = fake_client.decrypt_batch(
        name=derive_subject_key_name("s2", key=_NAMING_KEY.encode("utf-8")),
        ciphertexts=[ciphertexts[1]],
        context=b"email",
    )
    assert pt1 == [b"a@example.com"]
    assert pt2 == [b"b@example.com"]

    actions = {c.field_name: c.action for c in manifest.columns}
    assert actions["email"] == "reversible_encrypt"
    # A DIRECT_IDENTIFIER protected by reversible_encrypt is ciphertext,
    # not cleartext -- excluded from direct_identifiers_released.
    assert "email" not in manifest.direct_identifiers_released


def test_reversible_encrypt_aborts_when_naming_scheme_version_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """docs/adr/0037: a pack using reversible_encrypt must abort before
    ever calling Vault if the operator has not declared the subject-key
    naming scheme version -- exactly the check a rollback across a
    naming-scheme change relies on. Vault is never even reached: no
    resolve_vault_client patch is installed, so a call that got past
    this check would fail for an unrelated reason (proving the abort
    happens at the RIGHT point, not merely that a run doesn't succeed)."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.delenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", raising=False)

    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_REVERSIBLE_ENCRYPT_TAXONOMY,
        policy_yaml=_REVERSIBLE_ENCRYPT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "subject_id": ["s1"],
            "email": ["a@example.com"],
            "dob": ["1990-01-01"],
            "currency": ["GBP"],
        },
    )

    with pytest.raises(ConfigurationError, match="SUBJECT_KEY_NAMING_SCHEME_VERSION"):
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: _RecordingSink(),
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
        )
    assert not (tmp_path / "run.manifest.json").exists()


def test_reversible_encrypt_missing_subject_id_field_in_data_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """policy.subject_id_field references a column this run's actual CSV
    doesn't have -- must fail closed with a clear PolicyError, not a
    ColumnNotFound error surfacing from deep inside collect()."""
    from privacy_engine.vault.fake import FakeVaultClient

    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")
    monkeypatch.setattr(
        "privacy_engine.orchestrator.resolve_vault_client", lambda: FakeVaultClient()
    )

    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_REVERSIBLE_ENCRYPT_TAXONOMY,
        policy_yaml=_REVERSIBLE_ENCRYPT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            # no subject_id column at all
            "email": ["a@example.com", "b@example.com"],
            "dob": ["1990-01-01", "1985-06-15"],
            "currency": ["GBP", "USD"],
        },
    )
    sink = _RecordingSink()

    with pytest.raises(PolicyError, match="subject_id_field"):
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
        )
    assert not sink.write_called


def test_reversible_encrypt_without_vault_env_vars_aborts_closed(tmp_path: Path) -> None:
    """A pack that uses reversible_encrypt but has no Vault configured at
    all -- ConfigurationError, before any data is read (same discipline
    as the missing-HMAC-key case above)."""
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_REVERSIBLE_ENCRYPT_TAXONOMY,
        policy_yaml=_REVERSIBLE_ENCRYPT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "subject_id": ["s1"],
            "email": ["a@example.com"],
            "dob": ["1990-01-01"],
            "currency": ["GBP"],
        },
    )
    sink = _RecordingSink()

    with pytest.raises(ConfigurationError):
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
        )
    assert not sink.write_called


def test_column_aliases_rename_before_classification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A source using a different naming convention (rawEmail/rawDob) is
    normalised to the taxonomy's expected names BEFORE classification, per
    domains/<pack>/column_aliases.yaml -- and the applied renames are
    recorded on the manifest for audit."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    (domains_root / "test_pack" / "column_aliases.yaml").write_text(
        """
version: 1
domain: test_pack
aliases:
  email: [rawEmail]
  dob: [rawDob]
"""
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "rawEmail": ["a@example.com", "b@example.com"],
            "rawDob": ["1990-01-01", "1985-06-15"],
            "currency": ["GBP", "USD"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.column_renames == {"rawEmail": "email", "rawDob": "dob"}
    actions = {c.field_name: c.action for c in manifest.columns}
    assert actions == {"email": "pseudonymise", "dob": "generalise_age", "currency": "passthrough"}
    assert sink.written_frame is not None
    assert set(sink.written_frame.columns) == {"email", "dob", "currency"}


def test_no_column_aliases_file_leaves_columns_and_manifest_unaffected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing behavior (no column_aliases.yaml present) is unchanged --
    manifest.column_renames is simply empty."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]},
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.column_renames == {}


# --- output_allowlist (PHASE_2_PLAN.md section 7.3) ------------------------

_ALLOWLIST_POLICY = _SIMPLE_POLICY + "\noutput_allowlist: [email, currency]\n"


def test_not_allowlisted_field_forced_to_suppress_column_and_tracked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """dob would otherwise resolve to generalise_age, but it isn't on the
    allowlist -- forced to suppress_column, and the drop is tracked
    separately from an ordinary suppression."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_ALLOWLIST_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.columns_dropped_by_allowlist == ["dob"]
    assert "dob" in manifest.columns_suppressed
    # Not the rule that would otherwise have generalised it.
    assert manifest.columns_suppressed_reasons == {"dob": "output_allowlist"}
    assert set(manifest.columns_dropped_by_allowlist) <= set(manifest.columns_suppressed)
    assert "dob" not in sink.written_frame.columns  # type: ignore[union-attr]
    assert {c.field_name for c in manifest.columns} == {"email", "currency"}


def test_allowlist_entry_matching_no_field_is_recorded_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    policy = _SIMPLE_POLICY + "\noutput_allowlist: [email, currency, no_such_field]\n"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=policy
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.allowlist_entries_unmatched == ["no_such_field"]


def test_no_allowlist_configured_drops_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """output_allowlist absent (None) is the existing, unrestricted
    behaviour -- distinct from an empty list, which would drop everything."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=_SIMPLE_POLICY
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.columns_dropped_by_allowlist == []
    assert manifest.allowlist_entries_unmatched == []


def test_allowlisting_out_a_quasi_id_weakens_suppress_rare_grouping_and_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """output_allowlist and suppress_rare interact: excluding dob from the
    allowlist means it's suppress_column'd before suppress_rare ever runs,
    so _resolve_quasi_id_field_names finds no present field for
    dob_exact -- same code path, same manifest field, as a stale
    quasi_id_rules reference (PHASE_2_PLAN.md section 7.3)."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    policy = _SIMPLE_POLICY + (
        "\nsuppress_rare:\n  k: 2\n  strategy: drop\n  quasi_id_rules: [dob_exact]\n"
        "output_allowlist: [email, currency]\n"
    )
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_SIMPLE_TAXONOMY, policy_yaml=policy
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "email": ["a@x.com", "b@x.com"],
            "dob": ["1990-01-01", "1991-01-01"],
            "currency": ["GBP", "GBP"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.columns_dropped_by_allowlist == ["dob"]
    assert manifest.suppress_rare_skipped_rules == ["dob_exact"]
    assert manifest.suppression is None


# --- Justification reaches the manifest, never the output data -------------

_JUSTIFICATION_MARKER = "Agreed-with-DPO-2026-08-09-xyz"

_JUSTIFIED_TAXONOMY = (
    _SIMPLE_TAXONOMY
    + """
  - id: condition_exact
    category: special_category
    match_type: exact
    pattern: "condition"
    description: "health data"
"""
)

_JUSTIFIED_POLICY = f"""
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{{action: pseudonymise, config: {{token_length: 16}}}}]
  dob_exact:
    levels: [{{action: generalise_age, config: {{band_size: 10, max_plausible_age: 120}}}}]
  currency_exact:
    levels: [{{action: passthrough}}]
  condition_exact:
    levels: [{{action: passthrough}}]
    justification:
      article_6_basis: "Art. 6(1)(f) legitimate interests"
      article_9_condition: "Art. 9(2)(h) health or social care management"
      author: "i.ema"
      recorded_on: "2026-08-09"
      note: "{_JUSTIFICATION_MARKER}"
category_fallback:
  direct_identifier: {{levels: [{{action: suppress_column}}]}}
  quasi_identifier: {{levels: [{{action: suppress_column}}]}}
  sensitive_attribute: {{levels: [{{action: suppress_column}}]}}
  free_text: {{levels: [{{action: suppress_column}}]}}
  special_category: {{levels: [{{action: suppress_column}}]}}
  non_sensitive: {{levels: [{{action: passthrough}}]}}
  unclassified: {{levels: [{{action: suppress_column}}]}}
validation:
  k: 1
  checks:
    k_anonymity: {{enabled: true, weight: 1.0}}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def test_justification_text_reaches_the_manifest_but_never_the_output_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Justification's note is operator-authored rationale, written to
    the manifest for audit on purpose (CLAUDE.md section 12) -- but it
    must never appear in the actual output DATA, since that column's
    values are unrelated patient/subject data, not the justification
    text. Regression guard against a future bug that accidentally wrote
    the justification into a data column instead of only ColumnOutcome."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_JUSTIFIED_TAXONOMY,
        policy_yaml=_JUSTIFIED_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            "email": ["a@x.com"],
            "dob": ["1990-01-01"],
            "currency": ["GBP"],
            "condition": ["diabetes"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    condition_outcome = next(c for c in manifest.columns if c.field_name == "condition")
    assert condition_outcome.justification is not None
    assert condition_outcome.justification.note == _JUSTIFICATION_MARKER

    manifest_json = manifest.model_dump_json()
    assert _JUSTIFICATION_MARKER in manifest_json  # supposed to be there, for audit

    assert sink.written_frame is not None
    for column in sink.written_frame.columns:
        for cell in sink.written_frame[column].to_list():
            assert _JUSTIFICATION_MARKER not in str(cell)


# --- validate -> gate -> write (Step 7) -------------------------------------

_RISK_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: dob_exact
    category: quasi_identifier
    match_type: exact
    pattern: "dob"
    description: "quasi identifier"
"""


def _risk_policy(k: int) -> str:
    return f"""
version: 1
domain: test_pack
rules:
  dob_exact:
    levels: [{{action: passthrough}}]
category_fallback:
  direct_identifier: {{levels: [{{action: suppress_column}}]}}
  quasi_identifier: {{levels: [{{action: suppress_column}}]}}
  sensitive_attribute: {{levels: [{{action: suppress_column}}]}}
  free_text: {{levels: [{{action: suppress_column}}]}}
  special_category: {{levels: [{{action: suppress_column}}]}}
  non_sensitive: {{levels: [{{action: passthrough}}]}}
  unclassified: {{levels: [{{action: suppress_column}}]}}
validation:
  k: {k}
  checks:
    k_anonymity: {{enabled: true, weight: 1.0}}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def test_critical_risk_blocks_writes_manifest_but_no_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    # 2 rows, each its own group of size 1 -- 100% violate k=2 -> CRITICAL.
    _write_csv(csv_path, {"dob": ["1990-01-01", "1980-01-01"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert not sink.write_called
    assert manifest.gate_decision == GateDecision.BLOCK
    assert manifest.composite_score == 1.0
    assert (tmp_path / "run.manifest.json").exists()


def test_high_risk_holds_writes_manifest_but_no_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    # groups: size 2 (survives k=2), and 3 singles (violate) -> 3/5 = 0.6 -> HIGH.
    _write_csv(
        csv_path,
        {
            "dob": [
                "1990-01-01",
                "1990-01-01",
                "1980-01-01",
                "1970-01-01",
                "1960-01-01",
            ]
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert not sink.write_called
    assert manifest.gate_decision == GateDecision.HOLD
    assert manifest.composite_score == pytest.approx(0.6)
    assert manifest.gate_override is None


def test_force_on_high_risk_writes_data_and_records_the_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {"dob": ["1990-01-01", "1990-01-01", "1980-01-01", "1970-01-01", "1960-01-01"]},
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        force=True,
        force_reason="urgent release, approved by DPO",
        operator="i.ema",
    )

    assert sink.write_called
    assert manifest.gate_decision == GateDecision.APPROVE
    assert manifest.gate_override is not None
    assert manifest.gate_override.operator == "i.ema"
    assert manifest.gate_override.original_decision == GateDecision.HOLD


def test_force_on_critical_risk_is_refused_and_aborts_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=2)
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"dob": ["1990-01-01", "1980-01-01"]})
    sink = _RecordingSink()

    with pytest.raises(GateOverrideRefusedError, match="never be overridden"):
        run_pipeline(
            source=CsvSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            force=True,
            force_reason="urgent release",
            operator="i.ema",
        )

    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_low_risk_approves_and_writes_normally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root, "test_pack", taxonomy_yaml=_RISK_TAXONOMY, policy_yaml=_risk_policy(k=1)
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"dob": ["1990-01-01", "1980-01-01"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.gate_decision == GateDecision.APPROVE
    assert manifest.risk_level is not None
    assert manifest.composite_score == 0.0


# --- direct_identifiers_released (decision 14) ------------------------------


def test_direct_identifier_released_via_passthrough_is_recorded_not_scored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    taxonomy = """
version: 1
domain: test_pack
rules:
  - id: ssn_exact
    category: direct_identifier
    match_type: exact
    pattern: "ssn"
    description: "confirmed raw retention"
"""
    policy = """
version: 1
domain: test_pack
rules:
  ssn_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  checks:
    k_anonymity: {enabled: false}
    uniqueness: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""
    _write_domain_pack(domains_root, "test_pack", taxonomy_yaml=taxonomy, policy_yaml=policy)
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"ssn": ["123-45-6789"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.direct_identifiers_released == ["ssn"]
    # No QUASI_IDENTIFIER exists at all -> NO_QUASI_IDENTIFIERS_DECLARED,
    # a degenerate OK/0.0/LOW state -- the released direct identifier is
    # recorded but plays no part in that score.
    assert manifest.composite_score == 0.0
    assert manifest.gate_decision == GateDecision.APPROVE


def test_no_direct_identifiers_released_is_an_empty_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    # email_exact routes to pseudonymise, not passthrough -- protected.
    assert manifest.direct_identifiers_released == []


_FREE_TEXT_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: notes_exact
    category: free_text
    match_type: exact
    pattern: "notes"
    description: "free text notes column"
"""

_FREE_TEXT_POLICY = """
version: 1
domain: test_pack
rules:
  notes_exact:
    levels: [{action: redact_free_text, config: {threshold: 0.5}}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def test_pack_recognizers_are_wired_into_redact_free_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """domains/<pack>/recognizers.yaml, when present, is loaded and
    injected into redact_free_text's config -- a structured identifier
    format the pack declares (WIDGET_ID here, matching a real pack's
    policy_number/claim_id/employee_id shape) is redacted alongside
    whatever the NER pass finds on its own, with no orchestrator branch
    beyond the existing action-name config injection (PHASE_4_PLAN.md
    section 2.3)."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_FREE_TEXT_TAXONOMY,
        policy_yaml=_FREE_TEXT_POLICY,
    )
    (domains_root / "test_pack" / "recognizers.yaml").write_text(
        """
version: 1
domain: test_pack
recognizers:
  - entity: WIDGET_ID
    patterns:
      - name: widget_id_format
        regex: '\\bWID-[0-9]{4}\\b'
        score: 0.9
    context: [widget]
"""
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {"notes": ["Sarah Chen flagged widget WID-4821 for review."]},
    )
    sink = _RecordingSink()
    benchmarks_path = tmp_path / "redaction_benchmarks.json"
    _write_redaction_benchmark(
        benchmarks_path,
        recognizers_path=domains_root / "test_pack" / "recognizers.yaml",
        threshold=0.5,
    )

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        redaction_benchmarks_path=benchmarks_path,
    )

    assert manifest.gate_decision == GateDecision.APPROVE
    assert sink.written_frame is not None
    redacted = sink.written_frame["notes"][0]
    assert "WID-4821" not in redacted
    assert "<WIDGET_ID>" in redacted
    assert "Sarah Chen" not in redacted


def test_no_recognizers_file_still_runs_ner_only_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pack with no recognizers.yaml at all (identical to every pack
    before this phase) redacts using NER alone -- recognizers.yaml is
    optional, matching column_aliases.yaml's established pattern."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_FREE_TEXT_TAXONOMY,
        policy_yaml=_FREE_TEXT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"notes": ["Sarah Chen called about the claim."]})
    sink = _RecordingSink()
    benchmarks_path = tmp_path / "redaction_benchmarks.json"
    _write_redaction_benchmark(benchmarks_path, recognizers_path=None, threshold=0.5)

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        redaction_benchmarks_path=benchmarks_path,
    )

    assert manifest.gate_decision == GateDecision.APPROVE
    assert sink.written_frame is not None
    assert "Sarah Chen" not in sink.written_frame["notes"][0]


def test_redact_free_text_without_a_benchmark_entry_aborts_before_source_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pack routing a rule to redact_free_text with no matching entry in
    the benchmark artifact must abort -- PHASE_4_PLAN.md section 0.1: "an
    unbenchmarked configuration may not release free text." Systemic,
    caught at startup before any data is read, same as the other startup
    checks in this file."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_FREE_TEXT_TAXONOMY,
        policy_yaml=_FREE_TEXT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"notes": ["Sarah Chen called about the claim."]})

    class _FailIfReadSource(CsvSource):
        def read(self) -> pl.LazyFrame:
            raise AssertionError("source.read() must not be called before the benchmark check")

    sink = _RecordingSink()
    # No benchmark file written at all -- an empty artifact, same as a
    # pack that has never been swept.
    empty_benchmarks_path = tmp_path / "redaction_benchmarks.json"

    with pytest.raises(PolicyError, match="no benchmark entry"):
        run_pipeline(
            source=_FailIfReadSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            redaction_benchmarks_path=empty_benchmarks_path,
        )

    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_redact_free_text_below_min_redaction_recall_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A benchmark entry exists but its recall is below the pack's
    declared validation.min_redaction_recall floor -- PHASE_4_PLAN.md
    section 0.1's fail-closed floor check, exercised through the full
    orchestrator (not just policy/validator.py in isolation)."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    policy_with_floor = _FREE_TEXT_POLICY.replace(
        "validation:\n  k: 1",
        "validation:\n  min_redaction_recall: 0.9\n  k: 1",
    )
    assert "min_redaction_recall: 0.9" in policy_with_floor
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_FREE_TEXT_TAXONOMY,
        policy_yaml=policy_with_floor,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"notes": ["Sarah Chen called about the claim."]})

    class _FailIfReadSource(CsvSource):
        def read(self) -> pl.LazyFrame:
            raise AssertionError("source.read() must not be called before the benchmark check")

    sink = _RecordingSink()
    benchmarks_path = tmp_path / "redaction_benchmarks.json"
    entry = {
        "pack": "test_pack",
        "model_name": DEFAULT_MODEL_NAME,
        "model_version": DEFAULT_MODEL_VERSION,
        "threshold": 0.5,
        "recognizer_set_hash": recognizer_set_hash(None),
        "overall": {"recall": 0.4, "precision": 1.0},  # below the 0.9 floor
        "per_entity": {},
    }
    benchmarks_path.write_text(json.dumps([entry]))

    with pytest.raises(PolicyError, match="min_redaction_recall"):
        run_pipeline(
            source=_FailIfReadSource(csv_path),
            domain_pack="test_pack",
            domains_root=domains_root,
            sink_factory=lambda fields: sink,
            sink_format="stub",
            sink_options={},
            manifest_destination=tmp_path / "run.manifest.json",
            reference_date=dt.date(2026, 8, 9),
            redaction_benchmarks_path=benchmarks_path,
        )

    assert not sink.write_called
    assert not (tmp_path / "run.manifest.json").exists()


def test_manifest_records_free_text_columns_released_and_benchmark_consulted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PHASE_4_PLAN.md section 8 Step 7: a run that redacts free text
    records which columns were released and the exact benchmark lookup
    (model/version/threshold/hash) plus recall that authorised it."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_FREE_TEXT_TAXONOMY,
        policy_yaml=_FREE_TEXT_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"notes": ["Sarah Chen called about the claim."]})
    sink = _RecordingSink()
    benchmarks_path = tmp_path / "redaction_benchmarks.json"
    _write_redaction_benchmark(benchmarks_path, recognizers_path=None, threshold=0.5)

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
        redaction_benchmarks_path=benchmarks_path,
    )

    assert manifest.free_text_columns_released == ["notes"]
    assert len(manifest.redaction_benchmarks_consulted) == 1
    consulted = manifest.redaction_benchmarks_consulted[0]
    assert consulted.model_name == DEFAULT_MODEL_NAME
    assert consulted.model_version == DEFAULT_MODEL_VERSION
    assert consulted.threshold == 0.5
    assert consulted.recognizer_set_hash == recognizer_set_hash(None)
    assert consulted.overall_recall == 1.0  # per _write_redaction_benchmark's fixed entry


def test_manifest_free_text_fields_empty_when_no_redaction_happens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A normal pack with no redact_free_text rule at all -- the
    overwhelming majority of runs before Step 9's golden regeneration --
    must show both new fields empty, matching direct_identifiers_released's
    existing "empty when none" convention."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_SIMPLE_TAXONOMY,
        policy_yaml=_SIMPLE_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(csv_path, {"email": ["a@x.com"], "dob": ["1990-01-01"], "currency": ["GBP"]})
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert manifest.free_text_columns_released == []
    assert manifest.redaction_benchmarks_consulted == []


# --- Phase 7: l_diversity end-to-end (sensitive_attribute resolution ->
# config assembly -> check execution -> composite score), mirroring how
# k_anonymity is proven end-to-end above rather than only at the unit level.


_L_DIVERSITY_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: age_band_exact
    category: quasi_identifier
    match_type: exact
    pattern: "age_band"
    description: "quasi identifier"
  - id: diagnosis_exact
    category: sensitive_attribute
    match_type: exact
    pattern: "diagnosis"
    description: "sensitive attribute"
"""

_L_DIVERSITY_POLICY = """
version: 1
domain: test_pack
rules:
  age_band_exact:
    levels: [{action: passthrough}]
  diagnosis_exact:
    levels: [{action: passthrough}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  l: 2
  checks:
    l_diversity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def test_l_diversity_end_to_end_through_a_real_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proves the full wiring for real: sensitive_attribute resolved from
    classification provenance, threaded into _check_config, the check
    actually run by the registry, and its score folded into the
    composite -- not just LDiversityCheck.run() called directly
    (tests/unit/test_l_diversity.py's job) or the policy schema/validator
    in isolation (test_policy_schema.py / test_policy_validator.py)."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_domain_pack(
        domains_root,
        "test_pack",
        taxonomy_yaml=_L_DIVERSITY_TAXONOMY,
        policy_yaml=_L_DIVERSITY_POLICY,
    )
    csv_path = tmp_path / "input.csv"
    _write_csv(
        csv_path,
        {
            # "a": both rows diagnosis=flu -> diversity 1, violates l=2.
            # "b"/"c"/"d": two distinct diagnoses each -> diversity 2, meet l=2.
            # 2 of 8 rows sit in the one violating group -> score 0.25 (MEDIUM
            # band, still APPROVEs) -- HIGH/CRITICAL would HOLD/BLOCK the
            # write and this test is about proving the wiring reaches the
            # sink, not about exercising the gate bands (that's the
            # dedicated risk-gate tests above).
            "age_band": ["a", "a", "b", "b", "c", "c", "d", "d"],
            "diagnosis": ["flu", "flu", "flu", "asthma", "migraine", "cold", "measles", "mumps"],
        },
    )
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(csv_path),
        domain_pack="test_pack",
        domains_root=domains_root,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 9),
    )

    assert sink.write_called
    assert manifest.gate_decision == GateDecision.APPROVE
    assert manifest.validation is not None
    results = {c.name: c for c in manifest.validation.checks}
    assert "l_diversity" in results
    l_result = results["l_diversity"]
    assert l_result.score == pytest.approx(0.25)  # 2 of 8 rows sit in the violating "a" group
    assert l_result.detail == {
        "l": 2,
        "groups_total": 4,
        "groups_below_l": 1,
        "min_diversity": 1,
        "rows_in_violating_groups": 2,
        "rows_total": 8,
    }
    assert manifest.composite_score == pytest.approx(0.25)  # the only enabled check, weight 1.0
