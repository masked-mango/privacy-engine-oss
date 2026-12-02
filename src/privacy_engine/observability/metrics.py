"""Prometheus metrics -- PHASE_6_PLAN.md section 4, and the section 1.3
rule that governs every instrument defined here: **every metric label is
drawn from a closed, declared set** -- domain pack name, action name, gate
decision, failure kind. Never a field value, never `run_id`, never a
subject identifier.

Every metric in this codebase is scraped, federated, and retained on
someone else's retention policy (section 1.3) -- unlike a manifest or a
log file, it cannot be deleted once it has left this process. That is why
the label-value discipline below is stricter than a log line's: `.labels()`
is called from exactly two functions in this whole module
(`record_run_outcome`, `record_failure`), never scattered across callers,
so the "what can a label actually be" question has one answer, not one per
call site (section 6.4: labels are passed explicitly, never read from
contextvars -- sourcing a label from ambient state is exactly the bug
class section 6.4 warns concurrency introduces for run_id in logs, and a
wrong metric label is permanent in a way a wrong log line is not).

`domain_pack` is not a hardcoded enum the way `gate_decision`/
`failure_kind`/`action` are, but it still satisfies the closed-set rule:
its cardinality is bounded by however many domain packs a deployment has
configured (low, stable, operator-controlled infrastructure, not user
data), sourced only from `RunManifest.domain_pack` -- itself already
validated at startup (config/settings.py) -- never from a raw field value.

A dedicated `CollectorRegistry`, not `prometheus_client`'s implicit global
default: keeps this module's metrics inspectable in isolation (the
allowlist test below), and gives a future `/metrics` endpoint (Step 5) a
registry to render that cannot silently pick up something an unrelated
import registered against the global default.
"""

from __future__ import annotations

from typing import Literal

from prometheus_client import CollectorRegistry, Counter, Histogram

from privacy_engine.core.errors import PrivacyEngineError, QuarantineRateExceededError
from privacy_engine.core.models import FailureKind
from privacy_engine.manifest import RunManifest

REGISTRY = CollectorRegistry()

runs_total = Counter(
    "privacy_engine_runs_total",
    "Total pipeline runs that reached a gate decision.",
    ["domain_pack", "gate_decision"],
    registry=REGISTRY,
)
records_in_total = Counter(
    "privacy_engine_records_in_total",
    "Input rows read, by domain pack. Authoritative count; the manifest "
    "(input_row_count) is its source of truth.",
    ["domain_pack"],
    registry=REGISTRY,
)
records_out_total = Counter(
    "privacy_engine_records_out_total",
    "Output rows written, by domain pack. Authoritative count; the "
    "manifest (output_row_count) is its source of truth.",
    ["domain_pack"],
    registry=REGISTRY,
)
suppression_rate = Histogram(
    "privacy_engine_suppression_rate",
    "Fraction of input rows suppress_rare removed, by domain pack. A "
    "distribution, not a duplicate of records_in/records_out: it answers "
    "how suppression behaves ACROSS runs, catching a pack drifting "
    "toward over-suppression before any single run looks wrong.",
    ["domain_pack"],
    registry=REGISTRY,
)
composite_risk_score = Histogram(
    "privacy_engine_composite_risk_score",
    "The composite re-identification risk score, by domain pack.",
    ["domain_pack"],
    buckets=(0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0),
    registry=REGISTRY,
)
failures_total = Counter(
    "privacy_engine_failures_total",
    "Runs that did not approve, by domain pack and failure kind.",
    ["domain_pack", "failure_kind"],
    registry=REGISTRY,
)
quarantined_values_total = Counter(
    "privacy_engine_quarantined_values_total",
    "Per-value quarantines, by domain pack and the action that quarantined them.",
    ["domain_pack", "action"],
    registry=REGISTRY,
)


def record_run_outcome(manifest: RunManifest) -> None:
    """Called once per run that reached a manifest (approve, hold, or
    block alike) -- never for a run that aborted before one was written
    (a systemic failure or quarantine-rate-exceeded never reaches here;
    see record_failure for those). Mirrors observability/audit.py's
    run_completed entry: the same "exists iff a manifest exists"
    correlation, for the same reason (docs/adr/0030)."""
    runs_total.labels(
        domain_pack=manifest.domain_pack, gate_decision=manifest.gate_decision.value
    ).inc()
    records_in_total.labels(domain_pack=manifest.domain_pack).inc(manifest.input_row_count)
    records_out_total.labels(domain_pack=manifest.domain_pack).inc(manifest.output_row_count)

    if manifest.suppression is not None and manifest.input_row_count > 0:
        rate = manifest.suppression.rows_suppressed / manifest.input_row_count
        suppression_rate.labels(domain_pack=manifest.domain_pack).observe(rate)
    # None means suppress_rare was not configured for this pack -- never
    # recorded as 0, which would conflate "not configured" with
    # "configured and suppressed nothing" (the same None-means-
    # NOT_CONFIGURED discipline RiskLevel/population_size already use).

    if manifest.composite_score is not None:
        composite_risk_score.labels(domain_pack=manifest.domain_pack).observe(
            manifest.composite_score
        )

    for outcome in manifest.columns:
        if outcome.quarantined_count:
            quarantined_values_total.labels(
                domain_pack=manifest.domain_pack, action=outcome.action
            ).inc(outcome.quarantined_count)

    if manifest.gate_decision.value == "block":
        record_failure(domain_pack=manifest.domain_pack, failure_kind="gate_block")


def record_failure(*, domain_pack: str, failure_kind: FailureKind) -> None:
    """The only entry point for a failures_total increment -- called
    directly by a caller's except block for the two exception-raised
    outcomes (systemic, quarantine_rate), and internally by
    record_run_outcome for the third (gate_block, which returns
    normally rather than raising -- PHASE_3_PLAN.md's own design)."""
    failures_total.labels(domain_pack=domain_pack, failure_kind=failure_kind).inc()


def failure_kind_for(exc: PrivacyEngineError) -> Literal["systemic", "quarantine_rate"]:
    """Classifies an exception that escaped run_pipeline() into the two
    exception-raised failure kinds. QuarantineRateExceededError is
    itself a SystemicError subclass (core/errors.py) but gets its own
    label -- everything else systemic (ConfigurationError,
    VaultConnectionError, ProhibitedFieldError, ...) buckets as
    "systemic". A ValueLevelError is never expected here: it is caught
    and converted to a per-value quarantine inside a transform and never
    propagates out of run_pipeline() at all."""
    if isinstance(exc, QuarantineRateExceededError):
        return "quarantine_rate"
    return "systemic"
