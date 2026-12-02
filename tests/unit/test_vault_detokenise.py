"""vault/detokenise.py -- audit-before-decrypt, always (PHASE_5_PLAN.md
section 1.3, docs/adr/0028), against FakeVaultClient. Real-Vault coverage
of the same behaviours is tests/integration/test_vault_integration.py's
job."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from privacy_engine.core.errors import DetokenisationAuditRequiredError, VaultConnectionError
from privacy_engine.vault.detokenise import detokenise
from privacy_engine.vault.erasure import ensure_subject_key
from privacy_engine.vault.fake import FakeVaultClient
from privacy_engine.vault.subject_keys import derive_subject_key_name

_NAMING_KEY = b"test-key-not-a-secret-detokenise-naming"
_NOW = dt.datetime(2026, 8, 16, 12, 0, 0, tzinfo=dt.UTC)


def test_round_trips_the_original_value(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"111-22-3333"], context=b"ssn")

    result = detokenise(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="subject-42",
        field_name="ssn",
        ciphertexts=[ct],
        operator="i.ema",
        audit_log_destination=tmp_path / "audit.jsonl",
        now=_NOW,
    )
    assert result == [b"111-22-3333"]


def test_missing_operator_refuses_and_writes_no_audit_entry(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    with pytest.raises(DetokenisationAuditRequiredError, match="PRIVACY_ENGINE_OPERATOR"):
        detokenise(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            field_name="ssn",
            ciphertexts=[ct],
            operator=None,
            audit_log_destination=audit_path,
            now=_NOW,
        )
    assert not audit_path.exists()


def test_blank_operator_refuses(tmp_path: Path) -> None:
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    with pytest.raises(DetokenisationAuditRequiredError):
        detokenise(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            field_name="ssn",
            ciphertexts=[ct],
            operator="   ",
            audit_log_destination=tmp_path / "audit.jsonl",
            now=_NOW,
        )


def test_audit_entry_is_written_before_decrypt_is_attempted(tmp_path: Path) -> None:
    """The audit log must already contain the entry at the moment
    decrypt_batch is invoked -- not merely 'eventually, if decrypt
    succeeds'."""
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    seen_audit_content_at_decrypt_time: list[str] = []
    real_decrypt = client.decrypt_batch

    def _spying_decrypt_batch(**kwargs: object) -> list[bytes]:
        seen_audit_content_at_decrypt_time.append(
            audit_path.read_text() if audit_path.exists() else ""
        )
        return real_decrypt(**kwargs)  # type: ignore[arg-type]

    client.decrypt_batch = _spying_decrypt_batch  # type: ignore[method-assign]

    detokenise(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="subject-42",
        field_name="ssn",
        ciphertexts=[ct],
        operator="i.ema",
        audit_log_destination=audit_path,
        now=_NOW,
    )
    assert len(seen_audit_content_at_decrypt_time) == 1
    assert seen_audit_content_at_decrypt_time[0] != ""


def test_audit_entry_persists_even_when_decrypt_subsequently_fails(tmp_path: Path) -> None:
    """Audit-first means the log records the ATTEMPT, not just successes
    -- a wrong-context or wrong-subject decrypt failure must not erase or
    skip the already-written entry."""
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    with pytest.raises(VaultConnectionError):
        detokenise(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            field_name="wrong-field-name",  # wrong context -> AEAD auth failure
            ciphertexts=[ct],
            operator="i.ema",
            audit_log_destination=audit_path,
            now=_NOW,
        )

    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["payload"]["field_name"] == "wrong-field-name"
    assert entry["operator"] == "i.ema"


def test_audit_entry_records_the_derived_key_name_not_the_raw_subject_id(
    tmp_path: Path,
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    client = FakeVaultClient()
    key_name = derive_subject_key_name("a-very-distinctive-subject-id", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    detokenise(
        client=client,
        naming_key=_NAMING_KEY,
        subject_id="a-very-distinctive-subject-id",
        field_name="ssn",
        ciphertexts=[ct],
        operator="i.ema",
        audit_log_destination=audit_path,
        now=_NOW,
    )

    raw_content = audit_path.read_text()
    assert "a-very-distinctive-subject-id" not in raw_content
    entry = json.loads(raw_content.splitlines()[0])
    assert entry["payload"]["subject_key_name"] == key_name


def test_detokenising_an_erased_subject_fails_closed(tmp_path: Path) -> None:
    from privacy_engine.vault.erasure import erase_subject

    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")
    erase_subject(client, key_name=key_name)

    with pytest.raises(VaultConnectionError):
        detokenise(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            field_name="ssn",
            ciphertexts=[ct],
            operator="i.ema",
            audit_log_destination=tmp_path / "audit.jsonl",
            now=_NOW,
        )


def test_audit_write_failure_refuses_closed_and_never_calls_decrypt(tmp_path: Path) -> None:
    """If the audit log itself cannot be written, decrypt must never be
    attempted -- the OSError->DetokenisationAuditRequiredError path,
    exercised by pointing the destination at a path whose parent is a
    FILE, not a directory, so mkdir()/open() both fail with OSError."""
    client = FakeVaultClient()
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY)
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")

    blocking_file = tmp_path / "not-a-directory"
    blocking_file.write_text("x")
    unwritable_destination = blocking_file / "audit.jsonl"

    decrypt_calls: list[object] = []
    client.decrypt_batch = lambda **kwargs: decrypt_calls.append(kwargs) or []  # type: ignore[method-assign]

    with pytest.raises(DetokenisationAuditRequiredError, match="could not write audit log entry"):
        detokenise(
            client=client,
            naming_key=_NAMING_KEY,
            subject_id="subject-42",
            field_name="ssn",
            ciphertexts=[ct],
            operator="i.ema",
            audit_log_destination=unwritable_destination,
            now=_NOW,
        )
    assert decrypt_calls == []
