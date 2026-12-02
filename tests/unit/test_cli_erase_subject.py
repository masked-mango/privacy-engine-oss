"""cli.py's `erase-subject` command -- a thin wrapper over
vault/erasure.py's erase_subject_with_audit, against FakeVaultClient so
this runs unconditionally (real-Vault coverage is
tests/integration/test_vault_integration.py's job, docs/adr/0038)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app
from privacy_engine.vault.erasure import ensure_subject_key
from privacy_engine.vault.fake import FakeVaultClient
from privacy_engine.vault.subject_keys import derive_subject_key_name

runner = CliRunner()
_NAMING_KEY = "test-key-not-a-secret-cli-erase-naming"


@pytest.fixture(autouse=True)
def _operator_and_scheme_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_OPERATOR", "i.ema")
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")


def test_erase_subject_succeeds_and_prints_the_key_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "erase-subject",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--audit-log-path",
            str(audit_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert key_name in result.output
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["event_type"] == "erasure"
    assert entry["operator"] == "i.ema"
    assert entry["payload"]["subject_key_name"] == key_name


def test_erase_subject_without_operator_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_OPERATOR", raising=False)
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "erase-subject",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--audit-log-path",
            str(audit_path),
        ],
    )

    assert result.exit_code == 1
    assert "PRIVACY_ENGINE_OPERATOR" in result.output
    assert not audit_path.exists()


def test_erase_subject_without_naming_scheme_version_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", raising=False)
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)

    result = runner.invoke(
        app,
        [
            "erase-subject",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--audit-log-path",
            str(tmp_path / "audit.jsonl"),
        ],
    )

    assert result.exit_code == 1
    assert "SUBJECT_KEY_NAMING_SCHEME_VERSION" in result.output


def test_erase_subject_on_a_nonexistent_subject_fails_closed_but_still_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "erase-subject",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "never-created-subject",
            "--audit-log-path",
            str(audit_path),
        ],
    )

    assert result.exit_code == 1
    assert "error:" in result.output
    assert audit_path.exists()


def test_erase_subject_actually_destroys_decryptability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"secret"], context=b"ssn")

    result = runner.invoke(
        app,
        [
            "erase-subject",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--audit-log-path",
            str(tmp_path / "audit.jsonl"),
        ],
    )
    assert result.exit_code == 0, result.output

    from privacy_engine.core.errors import VaultConnectionError

    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=[ct], context=b"ssn")
