"""Async run state -- PHASE_6_PLAN.md section 2.5 / step 4.

A future FastAPI trigger/status endpoint (Step 5) depends on
core.types.JobStore, never on FileJobStore directly, mirroring how the
orchestrator depends on core.types.Sink and never on Parquet (CLAUDE.md
section 3). FileJobStore is the one implementation Phase 6 ships -- see
docs/adr/0033 for why a file store was chosen over in-memory or a
database.
"""

from __future__ import annotations

from privacy_engine.jobs.file_store import FileJobStore

__all__ = ["FileJobStore"]
