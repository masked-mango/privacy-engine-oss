"""Protocols every phase implements against.

Source and Classifier are implemented in Phase 0. Sink and Transform are
implemented in Phase 1 -- their signatures are specified fully now, per the
Phase 0 brief ("this is the contract every later phase implements against,
so get it reviewed"). A Protocol costs nothing at runtime, so specifying
all four now carries none of the risk a premature abstract base class with
real code would.

Check (Phase 3) is the fifth and last of the five protocols CLAUDE.md
section 5 names for this module -- specified now, implemented by six
concrete checks landing in validate/ in one phase (PHASE_3_PLAN.md section
3.1: "the one seam in this codebase never reviewed ahead of its
implementation").

VaultClient (Phase 5) is a sixth, added for reversible pseudonymisation
(docs/adr/0025) -- PHASE_5_PLAN.md section 1.1's seam: transforms/
tokenize.py never constructs a client, reads an env var, or knows a URL;
it receives an already-resolved VaultClient (vault/config.py, mirroring
config/keys.py's resolution pattern) and calls only this protocol.
FakeVaultClient (vault/fake.py, unit/property tests) and HvacVaultClient
(vault/hvac_client.py, real dev-mode Vault) are the two implementations.

JobStore (Phase 6) is a seventh, for async run state (PHASE_6_PLAN.md
section 2.5) -- a future FastAPI trigger/status endpoint (Step 5) depends
on this protocol, never on a concrete storage mechanism, the same
Sink-not-Parquet seam CLAUDE.md section 3 already establishes.
jobs/file_store.py's FileJobStore is the one implementation Phase 6 ships.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

import polars as pl

from privacy_engine.core.models import (
    CheckResult,
    Classification,
    FailureKind,
    Field,
    JobRecord,
    VaultKeyConfig,
)


@runtime_checkable
class Source(Protocol):
    """Reads a dataset and exposes its schema. Phase 0 implementations: CSV, Parquet."""

    def read_schema(self) -> list[Field]:
        """Return column metadata without materializing row data.

        Stable, sorted by position.
        """
        ...

    def read(self) -> pl.LazyFrame:
        """Return a lazy frame over the full dataset.

        No eager materialization here -- callers (Phase 1 orchestrator)
        decide when to collect(). Not called anywhere in Phase 0's own
        classify code path; classification is proven to work from
        read_schema() alone.
        """
        ...

    @property
    def source_id(self) -> str:
        """Stable identifier for logging (e.g. resolved file path).

        Never includes row values.
        """
        ...


@runtime_checkable
class Sink(Protocol):
    """Writes a transformed dataset out.

    NOT implemented in Phase 0 (io/sinks/ is an empty package) -- signature
    specified now per the Phase 0 brief.
    """

    def write(self, data: pl.LazyFrame, *, run_id: str) -> None:
        """Persist data.

        Implementations must not log row values; only counts, paths, and run_id.
        """
        ...

    @property
    def sink_id(self) -> str: ...


@runtime_checkable
class Transform(Protocol):
    """Pure function over a Polars expression or frame.

    NOT implemented in Phase 0 (transforms/ is an empty package) --
    signature specified now per the Phase 0 brief. Contract: no I/O, no
    logging of values, no global state, no clock (CLAUDE.md sections 4, 5) --
    reference_date, if a transform needs one, is an explicit parameter.
    """

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame: ...

    @property
    def name(self) -> str: ...


@runtime_checkable
class Classifier(Protocol):
    """Maps a set of Fields to Classifications using a taxonomy.

    Phase 0 implementation: classify/classifier.py (pattern-driven,
    taxonomy-YAML-backed).
    """

    def classify(self, fields: list[Field]) -> list[Classification]:
        """Return one Classification per input Field, same order as input
        (stable/sorted per CLAUDE.md section 4).

        Never raises for an individual unmatched field -- unmatched maps to
        Category.UNCLASSIFIED, not an exception. Only raises TaxonomyError
        if the taxonomy itself is unusable, including an ambiguous
        highest-precedence match discovered while classifying a real field.
        """
        ...

    @property
    def domain_pack(self) -> str: ...


@runtime_checkable
class Check(Protocol):
    """One privacy measurement over a finished output frame.

    Pure and deterministic (CLAUDE.md section 4): no clock, no unseeded
    randomness, no I/O, no logging of values. Never raises for a data
    condition -- an unrunnable check returns
    CheckResult(status=COULD_NOT_RUN, reason_code=...). Only a genuine
    engine bug propagates an exception.

    Phase 3 implementation: validate/ (k-anonymity, uniqueness,
    prosecutor/marketer/journalist linkage risk). validate/registry.py
    maps a check name to an implementation exactly as
    transforms/registry.py does for transforms -- the gate never contains
    `if check_name == ...`.
    """

    def run(
        self,
        data: pl.LazyFrame,
        *,
        quasi_identifiers: list[str],
        config: dict[str, object],
    ) -> CheckResult:
        """Measure risk over the already-transformed output frame.

        quasi_identifiers: the PHASE_3_PLAN.md section 4.1 output-surface
        QI set (from classification provenance, intersected with columns
        actually present in `data`) -- never inferred from dtype,
        cardinality, or column-name patterns.
        """
        ...

    @property
    def name(self) -> str: ...


@runtime_checkable
class VaultClient(Protocol):
    """Vault transit primitives reversible_encrypt is built on
    (docs/adr/0025, docs/adr/0026) -- a thin protocol over exactly the
    operations the Vault spike (docs/spikes/0001-vault-key-destruction.md)
    verified, and no more: this package builds the client seam, not the
    per-subject key lifecycle (a later step, per PHASE_5_PLAN.md section
    4's roadmap).

    Every operation is systemic on failure (PHASE_5_PLAN.md section 1.2):
    implementations raise core/errors.py's VaultConnectionError, never
    return a sentinel or degrade to a partial result. There is no
    per-value quarantine path here -- a Vault outage aborts the whole run,
    the same fail-closed instinct as RedactionEngineError.

    Batch-shaped by design, not convenience (section 1.1): a per-row round
    trip to Vault over hundreds of thousands of rows is network-bound and
    unfixable by a faster machine. encrypt_batch/decrypt_batch take and
    return same-length, same-order lists -- callers must never assume a
    1:1 network call per element.
    """

    def create_convergent_key(self, *, name: str) -> None:
        """Create a new transit key with convergent_encryption=True,
        derived=True. Idempotency is not promised -- calling this for a
        key that already exists is implementation-defined (Vault itself
        treats it as a no-op returning the existing key unchanged; callers
        that need idempotency should check via read_key_config first)."""
        ...

    def read_key_config(self, *, name: str) -> VaultKeyConfig:
        """Read back a key's policy-level configuration -- the primitive
        docs/adr/0026's startup determinism check is built on."""
        ...

    def encrypt_batch(self, *, name: str, plaintexts: list[bytes], context: bytes) -> list[str]:
        """Encrypt a batch of plaintexts under one key and one context,
        returning Vault's own ciphertext strings (e.g. "vault:v1:..."),
        same length and order as plaintexts. One context per call -- a
        batch spanning multiple subjects/contexts is multiple calls, since
        convergent encryption's determinism is defined per (key, context,
        plaintext), not per key alone."""
        ...

    def decrypt_batch(self, *, name: str, ciphertexts: list[str], context: bytes) -> list[bytes]:
        """Decrypt a batch of ciphertexts produced by encrypt_batch under
        the same key and context, same length and order as ciphertexts."""
        ...

    def rotate_key(self, *, name: str) -> None:
        """Create a new key version; every prior version remains valid
        for decryption until explicitly trimmed."""
        ...

    def update_key_config(
        self,
        *,
        name: str,
        min_decryption_version: int | None = None,
        min_encryption_version: int | None = None,
    ) -> None:
        """Update the key's version floors. Raising min_decryption_version
        is an ACCESS CONTROL, not erasure (docs/spikes/0001, finding 5) --
        the version remains fully restorable by lowering it again, right
        up until trim_key actually destroys the material."""
        ...

    def trim_key(self, *, name: str, min_available_version: int) -> None:
        """Permanently destroy key material below min_available_version --
        verified irreversible by docs/spikes/0001 (finding 6): Vault  # noqa: claim-reviewed
        refuses even the attempt to lower the floor back below a trimmed
        version afterward. The actual erasure primitive crypto-shredding
        is built on."""
        ...


@runtime_checkable
class JobStore(Protocol):
    """Persists async run state (PHASE_6_PLAN.md section 2.5 / step 4) --
    the seam a future FastAPI trigger/status endpoint (Step 5) depends on,
    never a concrete storage mechanism directly, mirroring why the
    orchestrator knows about Sink and never about Parquet (CLAUDE.md
    section 3). jobs/file_store.py is the one implementation Phase 6 ships
    (a file per job, atomic writes); the protocol exists so that choice is
    swappable later without the API layer changing.

    Every method is systemic on failure: implementations raise
    core/errors.py's JobStoreError, never a sentinel, never a silent
    overwrite of an inconsistent record -- the job store is the second
    piece of mutable state this engine holds (after Phase 5's per-subject
    Vault keys), and a caller trusts that a returned JobRecord is an
    honest account of what happened.
    """

    def create(self, *, job_id: str, domain_pack: str) -> JobRecord:
        """Create a new job record in PENDING state. Raises JobStoreError
        if job_id already has a record -- never a silent overwrite."""
        ...

    def mark_running(self, job_id: str) -> JobRecord:
        """Transition PENDING -> RUNNING, stamping started_at. Raises
        JobStoreError if the job does not exist or is not PENDING."""
        ...

    def mark_succeeded(self, job_id: str, *, manifest_path: Path) -> JobRecord:
        """Transition RUNNING -> SUCCEEDED, stamping finished_at and
        recording where the run's manifest was written. Raises
        JobStoreError if the job does not exist or is not RUNNING."""
        ...

    def mark_failed(self, job_id: str, *, failure_kind: FailureKind) -> JobRecord:
        """Transition RUNNING -> FAILED, stamping finished_at. Raises
        JobStoreError if the job does not exist or is not RUNNING."""
        ...

    def get(self, job_id: str) -> JobRecord | None:
        """Return the current record, or None if job_id is unknown --
        never raises for a simple not-found, since that is an expected
        outcome for a status query, not a store fault."""
        ...

    def recover_interrupted(self) -> list[JobRecord]:
        """Called once at process startup (PHASE_6_PLAN.md section 2.5):
        any job still recorded as RUNNING cannot possibly still be
        executing in a fresh process, so each is transitioned to FAILED
        (failure_kind="systemic") rather than left to report a status
        that can never become true again. Returns every record that was
        transitioned, so a caller can log or record a metric for each.
        Never deletes a record and never leaves one silently RUNNING."""
        ...
