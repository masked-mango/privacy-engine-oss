"""File-backed JobStore -- PHASE_6_PLAN.md section 2.5 / step 4's chosen
persistence model: one JSON file per job under a root directory, written
atomically (temp-then-replace, the same pattern manifest.py's
write_manifest_atomically and every Sink already use).

Why a file over in-memory or a database (the three options section 6.5
named): in-memory loses every in-flight and completed job silently on
restart, which section 2.5 says explicitly must not happen without at
least stating that loss out loud -- a file survives a restart, so the
runbook's "recoverable" claim can be true rather than caveated away. A
database is a new infrastructure dependency and a new operational surface
for a project that otherwise persists every piece of mutable/durable
state -- manifests, the audit log, domain packs -- as files on disk
already (CLAUDE.md section 7: justify a new dependency); a file store is
the one option consistent with every persistence decision this project
has already made, not a new pattern introduced for this one component.

Restart semantics, stated explicitly per section 2.5's requirement that
they not be left for an operator to discover during an incident: a
RUNNING job's record survives a process restart, but the worker thread
that was executing it does not -- there is no way for a fresh process to
know whether the original run is somehow still alive. recover_interrupted()
therefore treats every RUNNING record found at startup as failed,
unconditionally -- the same fail-closed instinct CLAUDE.md section 1.5
applies to every other state the engine cannot verify. Single-instance
deployment is the assumption this implementation makes (section 6.2:
multi-instance orchestration is out of scope for this phase); a
horizontally-scaled deployment sharing one store directory across
processes is a stated limitation for step 8's runbook, not a case this
class handles (concurrent writers from *different processes* to the same
job file are not coordinated -- only concurrent calls within one
FileJobStore instance are, via the instance lock below).
"""

from __future__ import annotations

import datetime as dt
import threading
from pathlib import Path

from privacy_engine.core.errors import JobStoreError
from privacy_engine.core.models import FailureKind, JobRecord, JobStatus


class FileJobStore:
    """core/types.py's JobStore protocol, backed by one JSON file per job
    under `root`.

    `root` must already exist. Mirrors config/settings.py's "parent
    directory must exist, the file itself need not" convention for
    output_path/manifest_path/audit_log_path -- a store pointed at a
    nonexistent directory is a startup configuration error to surface
    immediately, not something to silently mkdir into existence, since
    the filesystem layout a production deployment writes into should be
    provisioned deliberately.

    Thread-safe within one instance: every read-modify-write sequence
    (a status transition) is guarded by one instance-wide lock. A single
    lock across all jobs, not one per job_id, is deliberate -- this
    store's expected concurrency is "a handful of runs in flight in one
    process" (PHASE_6_PLAN.md's own acceptance scenario), not a workload
    where lock contention across unrelated jobs would matter; per-job
    locking would be premature for a scale this design was never asked to
    handle.
    """

    def __init__(self, root: Path) -> None:
        if not root.is_dir():
            raise JobStoreError("<init>", f"job store root {root} does not exist")
        self._root = root
        self._lock = threading.Lock()

    def _path(self, job_id: str) -> Path:
        return self._root / f"{job_id}.json"

    def _read(self, job_id: str) -> JobRecord | None:
        path = self._path(job_id)
        if not path.is_file():
            return None
        try:
            return JobRecord.model_validate_json(path.read_text())
        except (OSError, ValueError) as exc:
            raise JobStoreError(job_id, f"could not read job record: {exc}") from exc

    def _write(self, record: JobRecord) -> None:
        path = self._path(record.job_id)
        tmp = path.with_suffix(path.suffix + ".tmp")
        try:
            tmp.write_text(record.model_dump_json(indent=2))
            tmp.replace(path)
        except OSError as exc:
            raise JobStoreError(record.job_id, f"could not write job record: {exc}") from exc

    def _require(self, job_id: str) -> JobRecord:
        record = self._read(job_id)
        if record is None:
            raise JobStoreError(job_id, "no job record exists for this job_id")
        return record

    def create(self, *, job_id: str, domain_pack: str) -> JobRecord:
        with self._lock:
            if self._path(job_id).exists():
                raise JobStoreError(job_id, "a job record already exists for this job_id")
            record = JobRecord(
                job_id=job_id,
                domain_pack=domain_pack,
                status=JobStatus.PENDING,
                created_at=dt.datetime.now(dt.UTC),
            )
            self._write(record)
            return record

    def mark_running(self, job_id: str) -> JobRecord:
        with self._lock:
            record = self._require(job_id)
            if record.status is not JobStatus.PENDING:
                raise JobStoreError(
                    job_id, f"cannot mark running: current status is {record.status.value!r}"
                )
            updated = record.model_copy(
                update={"status": JobStatus.RUNNING, "started_at": dt.datetime.now(dt.UTC)}
            )
            self._write(updated)
            return updated

    def mark_succeeded(self, job_id: str, *, manifest_path: Path) -> JobRecord:
        with self._lock:
            record = self._require(job_id)
            if record.status is not JobStatus.RUNNING:
                raise JobStoreError(
                    job_id, f"cannot mark succeeded: current status is {record.status.value!r}"
                )
            updated = record.model_copy(
                update={
                    "status": JobStatus.SUCCEEDED,
                    "finished_at": dt.datetime.now(dt.UTC),
                    "manifest_path": manifest_path,
                }
            )
            self._write(updated)
            return updated

    def mark_failed(self, job_id: str, *, failure_kind: FailureKind) -> JobRecord:
        with self._lock:
            record = self._require(job_id)
            if record.status is not JobStatus.RUNNING:
                raise JobStoreError(
                    job_id, f"cannot mark failed: current status is {record.status.value!r}"
                )
            updated = record.model_copy(
                update={
                    "status": JobStatus.FAILED,
                    "finished_at": dt.datetime.now(dt.UTC),
                    "failure_kind": failure_kind,
                }
            )
            self._write(updated)
            return updated

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            return self._read(job_id)

    def recover_interrupted(self) -> list[JobRecord]:
        """Scan every job record under `root` and fail-close any still
        recorded as RUNNING -- see the module docstring for why this is
        unconditional. Returns every record that was transitioned so a
        caller (Step 5's FastAPI startup) can log or record a metric for
        each; never silently swallowed."""
        with self._lock:
            recovered: list[JobRecord] = []
            for path in sorted(self._root.glob("*.json")):
                record = self._read(path.stem)
                if record is None or record.status is not JobStatus.RUNNING:
                    continue
                updated = record.model_copy(
                    update={
                        "status": JobStatus.FAILED,
                        "finished_at": dt.datetime.now(dt.UTC),
                        "failure_kind": "systemic",
                    }
                )
                self._write(updated)
                recovered.append(updated)
            return recovered
