"""Request and response models for the FastAPI app --
PHASE_6_PLAN.md section 2.1: "response models contain no data-bearing
field at all... never rows, never a cell, never a token's plaintext...
never an internal filesystem path."

Every class in THIS module whose name ends in "Response" is scanned by
tests/architecture/test_api_response_allowlist.py against a closed field
allowlist AND a closed field-type allowlist -- so adding a
`sample_rows: list[dict]` field to "help debugging" fails CI rather than
review, per section 2.1's own example. The type check is what makes this
"structurally incapable, not merely careful": a name-only allowlist could
still be defeated by a badly-typed field with an innocent-sounding name
(a `detail: dict[str, Any]` field could smuggle anything); every Response
field here is a scalar, a datetime, an enum, or a bounded list[str] of
reason codes -- never a dict, never bytes, never a nested model, never a
Path.

TriggerRunRequest is a request body, not scanned by that test -- the
caller supplying an input_path is not the engine handing one back; the
rule this module enforces is about what the engine returns, not what a
caller may send it.
"""

from __future__ import annotations

import datetime as dt
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from privacy_engine.core.models import FailureKind, JobStatus


class TriggerRunRequest(BaseModel):
    """Mirrors config.settings.Settings' Phase 1 run fields, minus every
    operator-workstation-specific one (--config file, CLI flags) and,
    deliberately, `force`/`force_reason` -- docs/adr/0034: a gate override
    requires an identified human operator (CLAUDE.md's
    GateOverrideRefusedError discipline), and a shared per-role API key
    authenticates a ROLE, not a person. Force stays a CLI-only operation,
    the same reasoning PHASE_6_PLAN.md section 2.2 already applies to
    detokenisation."""

    model_config = ConfigDict(frozen=True)

    input_path: str
    input_format: Literal["csv", "parquet"] = "csv"
    domain_pack: str
    output_path: str
    sink_format: Literal["parquet", "csv"] = "parquet"
    reference_date: dt.date | None = None
    max_quarantine_rate: float | None = None


class RunStatusResponse(BaseModel):
    """Both roles (RUNNER, AUDITOR) may read this -- counts, a category,
    a decision, never a value. Populated by reading the referenced
    manifest through JobRecord.manifest_path (never duplicated onto the
    job record itself, docs/adr/0033's "reference, don't duplicate"
    rule); gate_decision/failure_kind are None until the run reaches a
    terminal state."""

    model_config = ConfigDict(frozen=True)

    job_id: str
    domain_pack: str
    status: JobStatus
    created_at: dt.datetime
    started_at: dt.datetime | None = None
    finished_at: dt.datetime | None = None
    gate_decision: str | None = None
    failure_kind: FailureKind | None = None


class RunDetailResponse(RunStatusResponse):
    """AUDITOR only (api/auth.py's Role.AUDITOR) -- everything
    RunStatusResponse carries, plus risk detail and gate-override
    identity. Still every field is a count, a category, a score, or an
    operator's identity string -- never a row, a cell, or a token."""

    risk_level: str | None = None
    composite_score: float | None = None
    input_row_count: int | None = None
    output_row_count: int | None = None
    gate_overridden: bool = False
    gate_override_operator: str | None = None


class HealthResponse(BaseModel):
    """PHASE_6_PLAN.md section 2.4: no dependency checks -- this
    literally cannot fail short of the process being unable to answer
    HTTP at all."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"] = "ok"


class ReadyResponse(BaseModel):
    """PHASE_6_PLAN.md section 2.4: Vault reachable (only if a served
    pack uses reversible_encrypt), every domain pack under domains_root
    valid, redaction_benchmarks.json loadable, every pack's HMAC key
    resolvable. `reasons` carries reason codes only (e.g.
    "domain_pack_invalid:hr", never a raw error message that might embed
    a path or a value) -- a bounded list[str] of codes, not free text."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ready", "not_ready"]
    reasons: list[str] = Field(default_factory=list)
