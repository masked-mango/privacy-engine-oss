"""create_app() -- PHASE_6_PLAN.md section 2 / step 5.

Endpoints:

  GET  /health          liveness only, no dependency checks (section 2.4)
  GET  /ready            Vault/domain-pack/benchmark/HMAC-key checks (api/readiness.py)
  GET  /metrics           Prometheus exposition (observability/metrics.py's REGISTRY)
  POST /runs              Role.RUNNER, rate-limited -- trigger a run
  GET  /runs/{job_id}      Role.RUNNER or Role.AUDITOR -- basic status
  GET  /runs/{job_id}/detail  Role.AUDITOR only -- risk/override detail

/health, /ready, and /metrics are deliberately UNAUTHENTICATED --
operational/infrastructure endpoints a liveness probe, a readiness probe,
and a Prometheus scraper hit, none of which carry per-run data or trigger
anything (docs/adr/0034). Every endpoint that reads or affects run state
requires a role, per section 2.3.

No detokenise endpoint exists here, and none is planned -- PHASE_6_PLAN.md
section 2.2's own decision, carried forward unchanged: detokenisation
stays a CLI operation requiring PRIVACY_ENGINE_OPERATOR, audited by
observability/audit.py. Force/gate-override is absent from POST /runs for
the identical reason, stated fresh for this surface in docs/adr/0034: a
shared per-role API key authenticates a ROLE, not an identified human
operator, and CLAUDE.md's GateOverrideRefusedError discipline requires
one.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from fastapi import Depends, FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from privacy_engine.api.auth import Role, require_role, resolve_all_api_keys
from privacy_engine.api.rate_limit import TokenBucket, rate_limit_dependency
from privacy_engine.api.readiness import check_readiness
from privacy_engine.api.schemas import (
    HealthResponse,
    ReadyResponse,
    RunDetailResponse,
    RunStatusResponse,
    TriggerRunRequest,
)
from privacy_engine.api.settings import ApiSettings, resolve_api_settings
from privacy_engine.core.errors import PrivacyEngineError
from privacy_engine.core.models import Field, JobRecord, JobStatus
from privacy_engine.core.types import Sink
from privacy_engine.io.sinks.csv import CsvSink
from privacy_engine.io.sinks.parquet import ParquetSink
from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.io.sources.parquet import ParquetSource
from privacy_engine.jobs.file_store import FileJobStore
from privacy_engine.manifest import read_manifest
from privacy_engine.observability.logging import bound_run_id
from privacy_engine.observability.metrics import (
    REGISTRY,
    failure_kind_for,
    record_failure,
    record_run_outcome,
)
from privacy_engine.orchestrator import run_pipeline

log = structlog.get_logger()


def _build_source(input_format: str, path: Path) -> CsvSource | ParquetSource:
    if input_format == "csv":
        return CsvSource(path)
    return ParquetSource(path)


def _domain_pack_looks_configured(domain_pack: str, *, domains_root: Path) -> bool:
    """A cheap, filesystem-only pre-check -- mirrors config.settings.
    Settings._validate_domain_pack_exists exactly -- so a typo'd
    domain_pack in a trigger request gets an immediate 400 instead of a
    job that is scheduled only to fail seconds later. Deliberately NOT
    the full validate_domain_pack_startup() (which also canary-checks
    Vault for a reversible_encrypt pack): running that twice per request
    would double a real network cost for no benefit over this filesystem
    check for the common typo case; the full validation still runs, once,
    inside the background run itself."""
    pack_dir = domains_root / domain_pack
    return (pack_dir / "taxonomy.yaml").is_file()


def _build_status_response(record: JobRecord) -> RunStatusResponse:
    gate_decision: str | None = None
    if record.status is JobStatus.SUCCEEDED and record.manifest_path is not None:
        manifest = read_manifest(record.manifest_path)
        gate_decision = manifest.gate_decision.value
    return RunStatusResponse(
        job_id=record.job_id,
        domain_pack=record.domain_pack,
        status=record.status,
        created_at=record.created_at,
        started_at=record.started_at,
        finished_at=record.finished_at,
        gate_decision=gate_decision,
        failure_kind=record.failure_kind,
    )


def _build_detail_response(record: JobRecord) -> RunDetailResponse:
    base = _build_status_response(record)
    risk_level: str | None = None
    composite_score: float | None = None
    input_row_count: int | None = None
    output_row_count: int | None = None
    gate_overridden = False
    gate_override_operator: str | None = None
    if record.status is JobStatus.SUCCEEDED and record.manifest_path is not None:
        manifest = read_manifest(record.manifest_path)
        risk_level = manifest.risk_level.value if manifest.risk_level is not None else None
        composite_score = manifest.composite_score
        input_row_count = manifest.input_row_count
        output_row_count = manifest.output_row_count
        gate_overridden = manifest.gate_override is not None
        if manifest.gate_override is not None:
            gate_override_operator = manifest.gate_override.operator
    return RunDetailResponse(
        **base.model_dump(),
        risk_level=risk_level,
        composite_score=composite_score,
        input_row_count=input_row_count,
        output_row_count=output_row_count,
        gate_overridden=gate_overridden,
        gate_override_operator=gate_override_operator,
    )


def _execute_run(
    job_id: str, request: TriggerRunRequest, job_store: FileJobStore, api_settings: ApiSettings
) -> None:
    """Runs synchronously -- called only via loop.run_in_executor, never
    directly from an async handler. Mirrors cli.py's run_cmd almost line
    for line: same run_pipeline() call shape, same PrivacyEngineError ->
    failure_kind_for()/record_failure() handling, same record_run_outcome()
    on success. The one structural difference is where state lands: a CLI
    invocation reports success/failure via exit code and stdout; this
    reports it via job_store transitions a caller polls for.

    All four parameters are POSITIONAL -- loop.run_in_executor() only
    ever calls a callable positionally (no support for kwargs), so this
    signature cannot use keyword-only parameters the way the rest of this
    codebase otherwise prefers."""
    job_store.mark_running(job_id)

    output_path = Path(request.output_path)
    manifest_destination = output_path.with_name(output_path.name + ".manifest.json")

    def sink_factory(fields: list[Field]) -> Sink:
        if request.sink_format == "csv":
            return CsvSink(output_path, schema=fields)
        return ParquetSink(output_path, schema=fields)

    reference_date = (
        request.reference_date if request.reference_date is not None else dt.date.today()
    )
    max_quarantine_rate = (
        request.max_quarantine_rate
        if request.max_quarantine_rate is not None
        else api_settings.max_quarantine_rate
    )

    with bound_run_id(job_id):
        try:
            source = _build_source(request.input_format, Path(request.input_path))
            manifest = run_pipeline(
                source=source,
                domain_pack=request.domain_pack,
                domains_root=api_settings.domains_root,
                sink_factory=sink_factory,
                sink_format=request.sink_format,
                sink_options={"compression": "snappy"} if request.sink_format == "parquet" else {},
                manifest_destination=manifest_destination,
                reference_date=reference_date,
                max_quarantine_rate=max_quarantine_rate,
                operator=None,
                redaction_benchmarks_path=api_settings.redaction_benchmarks_path,
                audit_log_destination=api_settings.audit_log_path,
                run_id=job_id,
            )
        except PrivacyEngineError as exc:
            kind = failure_kind_for(exc)
            job_store.mark_failed(job_id, failure_kind=kind)
            record_failure(domain_pack=request.domain_pack, failure_kind=kind)
            log.error("api_run_failed", job_id=job_id, reason=str(exc))
            return

        job_store.mark_succeeded(job_id, manifest_path=manifest_destination)
        record_run_outcome(manifest)
        log.info(
            "api_run_completed",
            job_id=job_id,
            gate_decision=manifest.gate_decision.value,
        )


def create_app(*, api_settings: ApiSettings | None = None) -> FastAPI:
    resolved_settings = api_settings if api_settings is not None else resolve_api_settings()
    configured_keys = resolve_all_api_keys()
    job_store = FileJobStore(resolved_settings.jobs_root)
    rate_bucket = TokenBucket(limit_per_minute=resolved_settings.rate_limit_requests_per_minute)

    require_runner = require_role(Role.RUNNER, configured_keys=configured_keys)
    require_any_role = require_role(Role.RUNNER, Role.AUDITOR, configured_keys=configured_keys)
    require_auditor = require_role(Role.AUDITOR, configured_keys=configured_keys)
    apply_rate_limit = rate_limit_dependency(rate_bucket, require_runner)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        recovered = job_store.recover_interrupted()
        for record in recovered:
            record_failure(domain_pack=record.domain_pack, failure_kind="systemic")
            log.warning("api_job_recovered_as_failed", job_id=record.job_id)
        yield

    app = FastAPI(title="Privacy Engine", lifespan=lifespan)
    app.state.job_store = job_store
    app.state.api_settings = resolved_settings

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse()

    @app.get("/ready", response_model=ReadyResponse)
    async def ready(response: Response) -> ReadyResponse:
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None,
            lambda: check_readiness(
                domains_root=resolved_settings.domains_root,
                redaction_benchmarks_path=resolved_settings.redaction_benchmarks_path,
            ),
        )
        if result.status != "ready":
            response.status_code = 503
        return result

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(content=generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)

    @app.post("/runs", response_model=RunStatusResponse, status_code=202)
    async def trigger_run(
        request: TriggerRunRequest,
        wait: bool = False,
        _role: Role = Depends(require_runner),
        _rate_limit: None = Depends(apply_rate_limit),
    ) -> RunStatusResponse:
        if not _domain_pack_looks_configured(
            request.domain_pack, domains_root=resolved_settings.domains_root
        ):
            raise HTTPException(
                status_code=400, detail=f"unknown domain_pack {request.domain_pack!r}"
            )

        job_id = str(uuid.uuid4())
        job_store.create(job_id=job_id, domain_pack=request.domain_pack)

        loop = asyncio.get_running_loop()
        future = loop.run_in_executor(
            None, _execute_run, job_id, request, job_store, resolved_settings
        )

        if wait:
            await future
            record = job_store.get(job_id)
            assert record is not None  # this handler just created it
            return _build_status_response(record)

        def _log_unexpected_exception(f: asyncio.Future[None]) -> None:
            exc = f.exception()
            if exc is not None:
                log.error("api_background_run_raised_unexpectedly", job_id=job_id, reason=str(exc))

        future.add_done_callback(_log_unexpected_exception)
        record = job_store.get(job_id)
        assert record is not None
        return _build_status_response(record)

    @app.get("/runs/{job_id}", response_model=RunStatusResponse)
    async def get_run_status(
        job_id: str, _role: Role = Depends(require_any_role)
    ) -> RunStatusResponse:
        record = job_store.get(job_id)
        if record is None:
            raise HTTPException(status_code=404, detail="unknown job_id")
        return _build_status_response(record)

    @app.get("/runs/{job_id}/detail", response_model=RunDetailResponse)
    async def get_run_detail(
        job_id: str, _role: Role = Depends(require_auditor)
    ) -> RunDetailResponse:
        record = job_store.get(job_id)
        if record is None:
            raise HTTPException(status_code=404, detail="unknown job_id")
        return _build_detail_response(record)

    return app
