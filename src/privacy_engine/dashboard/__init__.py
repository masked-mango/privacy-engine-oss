"""Read-only privacy-ops dashboard (PHASE_7_PLAN.md section 2, docs/adr/0042).

This package reads manifests and the audit log and displays them. It never
computes a privacy verdict itself, and it never reads a run's other artefacts --
its raw output, raw input, or quarantine records  # noqa: dashboard-boundary
-- both boundaries enforced mechanically by
tests/architecture/test_dashboard_boundary.py, not by review (CLAUDE.md
section 2's "enforce this mechanically" instinct, applied to this package
instead of core/).
"""

from __future__ import annotations
