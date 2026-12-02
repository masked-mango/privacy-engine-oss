"""Mechanical enforcement of PHASE_6_PLAN.md section 1.3's rule: every
metric label is drawn from a closed, declared set. Same discipline as
tests/architecture/test_claim_vocabulary.py and
test_no_domain_terms_in_core.py -- "rules that depend on someone noticing
get violated in month three" (CLAUDE.md section 2), applied here to a
leak surface that, unlike a log line or a manifest field, cannot be
deleted once scraped.

Inspects prometheus_client's own registered-collector state directly
(`_labelnames`/`_collector_to_names`) rather than collect()'d samples:
prometheus_client exposes label names publicly only via a Sample, which
does not exist until a label combination has actually been observed --
this test must catch an unsafe label on a metric NOBODY has recorded to
yet, not only ones already exercised elsewhere in the suite.
"""

from __future__ import annotations

from privacy_engine.observability.metrics import REGISTRY

_ALLOWED_LABEL_NAMES = frozenset({"domain_pack", "gate_decision", "failure_kind", "action"})
"""PHASE_6_PLAN.md section 1.3, verbatim: "domain pack name, action name,
risk level, gate decision, outcome, entity type." This project's actual
instrument set (section 4's table) only ever needed four of those --
risk_level/entity_type have no metric using them today. Extending this
set is the same class of decision as extending CLAUDE.md's banned-terms
list: deliberate, reviewed, never a quiet addition to make a new metric
pass."""

_DENYLIST_SUBSTRINGS = ("run_id", "subject", "value", "token", "field_value")
"""Belt and braces beyond the allowlist itself: a label name containing
one of these words is almost certainly the exact mistake section 1.3
warns about, even if it were somehow added to the allowlist above."""


def test_every_registered_metric_label_is_in_the_allowlist() -> None:
    hits: list[str] = []
    for collector in REGISTRY._collector_to_names:  # noqa: SLF001
        name = getattr(collector, "_name", repr(collector))
        labelnames = getattr(collector, "_labelnames", ())
        for label in labelnames:
            if label not in _ALLOWED_LABEL_NAMES:
                hits.append(f"{name}: unlisted label {label!r}")
    assert not hits, "\n".join(hits)


def test_no_registered_metric_label_matches_the_denylist() -> None:
    hits: list[str] = []
    for collector in REGISTRY._collector_to_names:  # noqa: SLF001
        name = getattr(collector, "_name", repr(collector))
        labelnames = getattr(collector, "_labelnames", ())
        for label in labelnames:
            for banned in _DENYLIST_SUBSTRINGS:
                if banned in label.lower():
                    hits.append(f"{name}: label {label!r} matches denylist term {banned!r}")
    assert not hits, "\n".join(hits)


def test_registry_actually_has_the_expected_metrics() -> None:
    """A guard against the allowlist test passing vacuously because
    metrics.py failed to import or register anything."""
    names = {getattr(c, "_name", None) for c in REGISTRY._collector_to_names}  # noqa: SLF001
    assert names == {
        "privacy_engine_runs",
        "privacy_engine_records_in",
        "privacy_engine_records_out",
        "privacy_engine_suppression_rate",
        "privacy_engine_composite_risk_score",
        "privacy_engine_failures",
        "privacy_engine_quarantined_values",
    }
