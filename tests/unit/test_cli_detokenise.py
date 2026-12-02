"""cli.py's `detokenise` command -- a thin wrapper over
vault/detokenise.py, against FakeVaultClient so this runs unconditionally
(real-Vault coverage is tests/integration/test_detokenise_cli.py's job).
"""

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
_NAMING_KEY = "test-key-not-a-secret-cli-detokenise-naming"


@pytest.fixture(autouse=True)
def _operator_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_OPERATOR", "i.ema")
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")


def test_detokenise_prints_the_recovered_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"111-22-3333"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--field-name",
            "ssn",
            "--ciphertext",
            ct,
            "--audit-log-path",
            str(audit_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "111-22-3333"
    assert audit_path.exists()
    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["operator"] == "i.ema"
    assert entry["payload"]["field_name"] == "ssn"


def test_detokenise_supports_a_repeated_ciphertext_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    ct1, ct2 = client.encrypt_batch(name=key_name, plaintexts=[b"a", b"b"], context=b"ssn")

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--field-name",
            "ssn",
            "--ciphertext",
            ct1,
            "--ciphertext",
            ct2,
            "--audit-log-path",
            str(tmp_path / "audit.jsonl"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == ["a", "b"]


def test_detokenise_without_operator_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_OPERATOR", raising=False)
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--field-name",
            "ssn",
            "--ciphertext",
            ct,
            "--audit-log-path",
            str(audit_path),
        ],
    )
    assert result.exit_code == 1
    assert "PRIVACY_ENGINE_OPERATOR" in result.output
    assert not audit_path.exists()


def test_detokenise_without_naming_key_env_var_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", raising=False)
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: FakeVaultClient())

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--field-name",
            "ssn",
            "--ciphertext",
            "vault:v1:doesnotmatter",
            "--audit-log-path",
            str(tmp_path / "audit.jsonl"),
        ],
    )
    assert result.exit_code == 1
    assert "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK" in result.output


def test_detokenise_requires_at_least_one_ciphertext(tmp_path: Path) -> None:
    """--ciphertext has no default, so typer/click itself enforces this
    (exit code 2, a usage error) before the command body ever runs --
    there is no reachable in-body check to test separately."""
    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
            "--field-name",
            "ssn",
            "--audit-log-path",
            str(tmp_path / "audit.jsonl"),
        ],
    )
    assert result.exit_code == 2
    assert "ciphertext" in result.output.lower()


def test_wrong_subject_id_fails_closed_and_still_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A subject id that never encrypted anything under this key --
    decrypt fails, but the audit entry for the ATTEMPT still exists."""
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"x"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "a-different-subject-entirely",
            "--field-name",
            "ssn",
            "--ciphertext",
            ct,
            "--audit-log-path",
            str(audit_path),
        ],
    )
    assert result.exit_code == 1
    assert audit_path.exists()
