"""detokenise() -- the DSAR access-request primitive: given a subject id,
the field name it was encrypted under, and the ciphertext(s)
reversible_encrypt previously produced, recovers the plaintext.

Audit-before-decrypt, always (docs/adr/0028, PHASE_5_PLAN.md section 1.3):
the audit entry is written and confirmed BEFORE any Vault decrypt call is
made. If the operator identity is missing, or the audit write itself
fails, this raises DetokenisationAuditRequiredError and never calls
decrypt_batch at all -- there is no code path here that reaches Vault
without a corresponding, already-written audit entry.

Writes into observability/audit.py's shared envelope (docs/adr/0030) --
this module used to own its own audit log format (vault/audit.py,
Phase 5), which Phase 6 absorbed into the engine-wide one/one/two shape
("one append-only log, one envelope, two event types") rather than
leaving a second, differently-shaped log an auditor would have to join by
hand against run_completed entries.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from privacy_engine.core.errors import DetokenisationAuditRequiredError
from privacy_engine.core.types import VaultClient
from privacy_engine.observability.audit import (
    DetokenisationAuditEntry,
    DetokenisationPayload,
    write_audit_entry,
)
from privacy_engine.vault.subject_keys import derive_subject_key_name


def detokenise(
    *,
    client: VaultClient,
    naming_key: bytes,
    subject_id: str,
    field_name: str,
    ciphertexts: list[str],
    operator: str | None,
    audit_log_destination: Path,
    now: dt.datetime,
) -> list[bytes]:
    """Same context convention transforms/tokenize.py's encrypt side uses
    by default: `field_name.encode("utf-8")`. A caller that encrypted with
    a non-default context must pass the matching field_name here or
    decryption fails with a real AEAD authentication error -- this
    function does not (and cannot) recover a context it was not given.
    """
    if operator is None or not operator.strip():
        raise DetokenisationAuditRequiredError(
            "PRIVACY_ENGINE_OPERATOR must be set to identify who is requesting detokenisation"
        )

    key_name = derive_subject_key_name(subject_id, key=naming_key)
    entry = DetokenisationAuditEntry(
        recorded_at=now,
        operator=operator,
        payload=DetokenisationPayload(
            subject_key_name=key_name,
            field_name=field_name,
            ciphertext_count=len(ciphertexts),
        ),
    )
    try:
        write_audit_entry(entry, destination=audit_log_destination)
    except OSError as exc:
        raise DetokenisationAuditRequiredError(f"could not write audit log entry: {exc}") from exc

    return client.decrypt_batch(
        name=key_name, ciphertexts=ciphertexts, context=field_name.encode("utf-8")
    )
