"""The engine's append-only audit trail -- PHASE_6_PLAN.md section 3: "one
append-only log, one envelope, two event types." `vault/audit.py`'s
Phase-5-only detokenisation log absorbs into this module's shared envelope
rather than staying a second, differently-shaped log an auditor would have
to join by hand -- its own docstring committed to exactly this ("Phase 6
absorbs this file's format rather than replacing it").

A THIRD event type, `erasure`, was added in Step 8 (docs/adr/0038) when
building the `erase-subject` CLI command surfaced that no operator-facing
entry point for DSAR erasure existed at all -- `vault/erasure.py`'s
`erase_subject` was a tested primitive with nothing calling it
operationally. Erasure cannot be undone once it completes (it is
IRREVERSIBLE) and is at least as consequential as  # noqa: claim-reviewed
detokenisation, so it gets the identical "audit before the sensitive
operation, required operator identity" discipline, not a lesser one.

**Relationship to the manifest, stated so the two never drift apart**: the
manifest (manifest.py) is the *per-run artefact* that travels with the
data -- one file, one run, replaced-atomically. The audit log is the
*cross-run, append-only record* that stays with the engine -- one growing
file, every run, entries never rewritten. A `run_completed` entry
REFERENCES its manifest by `run_id`, and never duplicates the manifest's
own content (column outcomes, check results, config) -- an auditor who
needs that detail joins on `run_id` against the manifest the run already
wrote. Deliberately no filesystem path in either payload: a manifest path
is deployment topology, not an identifier, and `run_id` is already the
stable join key regardless of where a given deployment archives manifests.

**Never a raw sensitive value** (CLAUDE.md section 1 rule 1). A
`detokenisation` entry's `subject_key_name` is
`vault/subject_keys.py`'s derived Vault key name, never the raw subject
id -- unchanged from the log this module absorbed.
"""

from __future__ import annotations

import datetime as dt
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict


class AuditEventType(str, Enum):
    RUN_COMPLETED = "run_completed"
    DETOKENISATION = "detokenisation"
    ERASURE = "erasure"


class RunCompletedPayload(BaseModel):
    model_config = ConfigDict(frozen=True)

    domain_pack: str
    gate_decision: str
    risk_level: str | None
    input_row_count: int
    output_row_count: int
    started_at: dt.datetime
    finished_at: dt.datetime


class DetokenisationPayload(BaseModel):
    model_config = ConfigDict(frozen=True)

    subject_key_name: str
    """vault/subject_keys.py's derive_subject_key_name() output -- never
    the raw subject id."""
    field_name: str
    ciphertext_count: int


class ErasurePayload(BaseModel):
    model_config = ConfigDict(frozen=True)

    subject_key_name: str
    """Same discipline as DetokenisationPayload's field of the same name
    -- the derived Vault key name, never the raw subject id."""


class RunCompletedAuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_type: Literal[AuditEventType.RUN_COMPLETED] = AuditEventType.RUN_COMPLETED
    recorded_at: dt.datetime
    run_id: str
    operator: str | None
    """Set iff this run's gate decision was overridden via --force
    (manifest.gate_override.operator) -- an operator asserted their
    identity to affect the outcome, which belongs in the audit trail the
    same way a detokenisation request's operator does. None for every
    ordinary, non-overridden run: completing a run requires no operator
    identity on its own (CLAUDE.md section 1 rule 7's gate is the
    control; §1.3's operator requirement was written for --force and for
    detokenisation specifically, not for every run)."""
    payload: RunCompletedPayload


class DetokenisationAuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_type: Literal[AuditEventType.DETOKENISATION] = AuditEventType.DETOKENISATION
    recorded_at: dt.datetime
    run_id: None = None
    """Detokenisation is not tied to any one run -- a DSAR request may
    reference ciphertext from any past run, or several."""
    operator: str
    """Required, never None -- PHASE_5_PLAN.md section 1.3's requirement,
    enforced by vault/detokenise.py before this entry is ever
    constructed."""
    payload: DetokenisationPayload


class ErasureAuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_type: Literal[AuditEventType.ERASURE] = AuditEventType.ERASURE
    recorded_at: dt.datetime
    run_id: None = None
    """Erasure is not tied to any one run, the same reasoning
    DetokenisationAuditEntry's run_id already documents."""
    operator: str
    """Required, never None -- the same PRIVACY_ENGINE_OPERATOR discipline
    detokenisation enforces, applied to an operation that is
    IRREVERSIBLE rather than merely disclosive.  # noqa: claim-reviewed"""
    payload: ErasurePayload


AuditEntry = RunCompletedAuditEntry | DetokenisationAuditEntry | ErasureAuditEntry


def write_audit_entry(entry: AuditEntry, *, destination: Path) -> None:
    """Appends one JSON line. Append-only by construction: opens in text
    APPEND mode, never truncates and never rewrites a prior line -- the
    log's value as a record of every past event depends on this codebase
    never editing a line once written. Raises OSError (not wrapped) on a
    write failure; callers that need a fail-closed response to that
    (vault/detokenise.py) turn it into one at their own layer -- this
    function's only job is writing one entry correctly."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8") as f:
        f.write(entry.model_dump_json())
        f.write("\n")
