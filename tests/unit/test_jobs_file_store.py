"""jobs/file_store.py's FileJobStore -- lifecycle transitions, the atomic
write, and restart recovery (PHASE_6_PLAN.md section 2.5 / step 4,
docs/adr/0033). Every test uses a fresh tmp_path directory as the store
root; restart is simulated by constructing a *second* FileJobStore
instance against the same root, since that is exactly what happens when a
process exits and a new one starts against the same persisted directory.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from privacy_engine.core.errors import JobStoreError
from privacy_engine.core.models import JobStatus
from privacy_engine.jobs.file_store import FileJobStore


def test_init_rejects_a_root_that_does_not_exist(tmp_path: Path) -> None:
    with pytest.raises(JobStoreError, match="does not exist"):
        FileJobStore(tmp_path / "missing")


def test_create_returns_a_pending_record(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    record = store.create(job_id="job-1", domain_pack="insurance")
    assert record.job_id == "job-1"
    assert record.domain_pack == "insurance"
    assert record.status is JobStatus.PENDING
    assert record.started_at is None
    assert record.finished_at is None


def test_create_persists_to_a_file_under_root(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    assert (tmp_path / "job-1.json").is_file()


def test_create_rejects_a_duplicate_job_id(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    with pytest.raises(JobStoreError, match="already exists"):
        store.create(job_id="job-1", domain_pack="insurance")


def test_get_returns_none_for_an_unknown_job_id(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    assert store.get("nonexistent") is None


def test_full_success_lifecycle(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")

    running = store.mark_running("job-1")
    assert running.status is JobStatus.RUNNING
    assert running.started_at is not None

    manifest_path = tmp_path / "run.manifest.json"
    succeeded = store.mark_succeeded("job-1", manifest_path=manifest_path)
    assert succeeded.status is JobStatus.SUCCEEDED
    assert succeeded.finished_at is not None
    assert succeeded.manifest_path == manifest_path

    assert store.get("job-1") == succeeded


def test_full_failure_lifecycle(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    store.mark_running("job-1")

    failed = store.mark_failed("job-1", failure_kind="quarantine_rate")
    assert failed.status is JobStatus.FAILED
    assert failed.finished_at is not None
    assert failed.failure_kind == "quarantine_rate"


def test_mark_running_rejects_a_job_that_is_not_pending(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    store.mark_running("job-1")
    with pytest.raises(JobStoreError, match="current status is 'running'"):
        store.mark_running("job-1")


def test_mark_succeeded_rejects_a_job_that_is_not_running(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    with pytest.raises(JobStoreError, match="current status is 'pending'"):
        store.mark_succeeded("job-1", manifest_path=tmp_path / "m.json")


def test_mark_failed_rejects_a_job_that_is_not_running(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    with pytest.raises(JobStoreError, match="current status is 'pending'"):
        store.mark_failed("job-1", failure_kind="systemic")


def test_transitions_on_an_unknown_job_id_raise(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    with pytest.raises(JobStoreError, match="no job record exists"):
        store.mark_running("nonexistent")


def test_recover_interrupted_fails_closed_a_running_job_after_a_simulated_restart(
    tmp_path: Path,
) -> None:
    """The exact restart scenario the module docstring describes: a job
    is RUNNING when the process dies, and a fresh FileJobStore instance
    against the same root (standing in for a fresh process) must not
    report it as still running forever."""
    first_process_store = FileJobStore(tmp_path)
    first_process_store.create(job_id="job-1", domain_pack="insurance")
    first_process_store.mark_running("job-1")

    second_process_store = FileJobStore(tmp_path)
    recovered = second_process_store.recover_interrupted()

    assert len(recovered) == 1
    assert recovered[0].job_id == "job-1"
    assert recovered[0].status is JobStatus.FAILED
    assert recovered[0].failure_kind == "systemic"
    assert recovered[0].finished_at is not None

    assert second_process_store.get("job-1").status is JobStatus.FAILED  # type: ignore[union-attr]


def test_recover_interrupted_leaves_pending_jobs_untouched(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")

    recovered = store.recover_interrupted()

    assert recovered == []
    assert store.get("job-1").status is JobStatus.PENDING  # type: ignore[union-attr]


def test_recover_interrupted_leaves_terminal_jobs_untouched(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="job-1", domain_pack="insurance")
    store.mark_running("job-1")
    succeeded = store.mark_succeeded("job-1", manifest_path=tmp_path / "m.json")

    recovered = store.recover_interrupted()

    assert recovered == []
    assert store.get("job-1") == succeeded


def test_recover_interrupted_handles_a_mix_of_job_states_in_one_root(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    store.create(job_id="pending-job", domain_pack="insurance")
    store.create(job_id="running-job", domain_pack="insurance")
    store.mark_running("running-job")
    store.create(job_id="done-job", domain_pack="insurance")
    store.mark_running("done-job")
    store.mark_succeeded("done-job", manifest_path=tmp_path / "m.json")

    recovered = store.recover_interrupted()

    assert [r.job_id for r in recovered] == ["running-job"]
    assert store.get("pending-job").status is JobStatus.PENDING  # type: ignore[union-attr]
    assert store.get("done-job").status is JobStatus.SUCCEEDED  # type: ignore[union-attr]


def test_a_corrupt_job_file_raises_rather_than_silently_dropping_it(tmp_path: Path) -> None:
    store = FileJobStore(tmp_path)
    (tmp_path / "job-1.json").write_text("not valid json")
    with pytest.raises(JobStoreError, match="could not read job record"):
        store.get("job-1")
