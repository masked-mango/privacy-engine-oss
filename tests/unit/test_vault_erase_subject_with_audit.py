"""vault/erasure.py's erase_subject_with_audit -- audit-before-erase,
always (docs/adr/0038), against FakeVaultClient. Mirrors
test_vault_detokenise.py's exact test shapes, since erase_subject_with_audit
is detokenise()'s sibling: same "audit written and confirmed before the
sensitive operation" discipline, applied to erasure instead of decryption.
Real-Vault coverage of the same behaviours is
tests/integration/test_vault_integration.py's job."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from privacy_engine.core.errors import ErasureAuditRequiredError, VaultConnectionError
from privacy_engine.vault.erasure import ensure_subject_key, erase_subject_with_audit
from privacy_engine.vault.fake import FakeVaultClient
from privacy_engine.vault.subject_keys import derive_subject_key_name

_NAMING_KEY = b"test-key-not-a-secret-erase-audit-naming"
_NOW = dt.datetime(2026, 8, 19, 12, 0, 0, tzinfo=dt.UTC)


def test_erases_and_returns_the_derived_key_name(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"111-22-3333"], context=b"ssn")

    result = erase_subject_with_audit(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="subject-42",
        operator="i.ema",
        audit_log_destination=tmp_path / "audit.jsonl",
        now=_NOW,
    )

    assert result == key_name
    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=[ct], context=b"ssn")


def test_missing_operator_refuses_and_writes_no_audit_entry(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    audit_path = tmp_path / "audit.jsonl"

    with pytest.raises(ErasureAuditRequiredError, match="PRIVACY_ENGINE_OPERATOR"):
        erase_subject_with_audit(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            operator=None,
            audit_log_destination=audit_path,
            now=_NOW,
        )
    assert not audit_path.exists()
    # The subject key must remain untouched -- never erase a subject
    # whose request was refused for lacking an operator identity.
    client.encrypt_batch(name=key_name, plaintexts=[b"still-alive"], context=b"ssn")


def test_blank_operator_refuses(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)

    with pytest.raises(ErasureAuditRequiredError):
        erase_subject_with_audit(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            operator="   ",
            audit_log_destination=tmp_path / "audit.jsonl",
            now=_NOW,
        )


def test_audit_entry_is_written_before_erasure_is_attempted(tmp_path: Path) -> None:
    """The audit log must already contain the entry at the moment
    trim_key (the actually-irreversible step) is invoked -- not merely
    'eventually, if erasure succeeds'."""
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    seen_audit_content_at_trim_time: list[str] = []
    real_trim = client.trim_key

    def _spying_trim_key(**kwargs: object) -> None:
        seen_audit_content_at_trim_time.append(
            audit_path.read_text() if audit_path.exists() else ""
        )
        real_trim(**kwargs)  # type: ignore[arg-type]

    client.trim_key = _spying_trim_key  # type: ignore[method-assign]

    erase_subject_with_audit(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="subject-42",
        operator="i.ema",
        audit_log_destination=audit_path,
        now=_NOW,
    )
    assert len(seen_audit_content_at_trim_time) == 1
    assert seen_audit_content_at_trim_time[0] != ""


def test_audit_entry_persists_even_when_erasure_subsequently_fails(tmp_path: Path) -> None:
    """Audit-first means the log records the ATTEMPT, not just successes
    -- erasing a subject id whose key was never created must not erase or
    skip the already-written entry."""
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()

    with pytest.raises(VaultConnectionError):
        erase_subject_with_audit(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="never-created-subject",
            operator="i.ema",
            audit_log_destination=audit_path,
            now=_NOW,
        )

    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["operator"] == "i.ema"
    assert entry["event_type"] == "erasure"


def test_audit_entry_records_the_derived_key_name_not_the_raw_subject_id(
    tmp_path: Path,
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()
    key_name = derive_subject_key_name("a-very-distinctive-subject-id", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    erase_subject_with_audit(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="a-very-distinctive-subject-id",
        operator="i.ema",
        audit_log_destination=audit_path,
        now=_NOW,
    )

    raw_content = audit_path.read_text()
    assert "a-very-distinctive-subject-id" not in raw_content
    entry = json.loads(raw_content.splitlines()[0])
    assert entry["payload"]["subject_key_name"] == key_name


def test_audit_write_failure_refuses_closed_and_never_erases(tmp_path: Path) -> None:
    """If the audit log itself cannot be written, erasure must never be
    attempted -- the OSError->ErasureAuditRequiredError path, exercised by
    pointing the destination at a path whose parent is a FILE, not a
    directory, so mkdir()/open() both fail with OSError."""
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    blocking_file = tmp_path / "not-a-directory"
    blocking_file.write_text("x")
    unwritable_destination = blocking_file / "audit.jsonl"

    trim_calls: list[object] = []
    client.trim_key = lambda **kwargs: trim_calls.append(kwargs)  # type: ignore[method-assign]

    with pytest.raises(ErasureAuditRequiredError, match="could not write audit log entry"):
        erase_subject_with_audit(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            operator="i.ema",
            audit_log_destination=unwritable_destination,
            now=_NOW,
        )
    assert trim_calls == []
    # The subject's ciphertext must remain fully decryptable -- erasure
    # never partially happened.
    pt = client.decrypt_batch(name=key_name, ciphertexts=[ct], context=b"ssn")
    assert pt == [b"x"]
