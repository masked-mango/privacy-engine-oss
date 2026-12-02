"""Read-only accessors over manifests and the audit log -- the ONLY place
this package touches disk. Both functions do exactly what their name says
and nothing else: list and parse, never compute a score, never derive a
verdict (PHASE_7_PLAN.md section 2.1: "the dashboard never recomputes,
only displays. If a number is not in a manifest or an audit entry, the
dashboard does not show it.").

Neither function accepts or constructs a path to any of a run's other
artefacts -- raw output, raw input, quarantine records  # noqa: dashboard-boundary
-- there is no parameter for one (dashboard/settings.py's DashboardSettings
has no such field to pass in).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import TypeAdapter

from privacy_engine.manifest import RunManifest, read_manifest
from privacy_engine.observability.audit import AuditEntry

_AUDIT_ENTRY_ADAPTER: TypeAdapter[AuditEntry] = TypeAdapter(AuditEntry)


def list_manifests(manifests_root: Path) -> list[RunManifest]:
    """Every *.manifest.json under manifests_root, oldest first by
    started_at. read_manifest() already fails loudly (pydantic
    validation) on a shape it cannot parse -- a malformed manifest aborts
    listing rather than being silently skipped, the same "a human must
    never believe they're seeing the full picture when they're not"
    instinct behind suppress_rare_skipped_rules being recorded rather
    than dropped."""
    manifests = [read_manifest(p) for p in sorted(manifests_root.glob("*.manifest.json"))]
    return sorted(manifests, key=lambda m: m.started_at)


def read_audit_entries(audit_log_path: Path) -> list[AuditEntry]:
    """Every line of the append-only JSONL log, in the file's own write
    order (oldest first) -- observability/audit.py never rewrites a line,
    so file order is chronological order. Empty list, not an error, when
    the log does not exist yet -- a brand-new deployment with zero runs
    so far is a valid, expected state, not a configuration failure."""
    if not audit_log_path.exists():
        return []
    entries: list[AuditEntry] = []
    with audit_log_path.open("r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if line:
                entries.append(_AUDIT_ENTRY_ADAPTER.validate_json(line))
    return entries
