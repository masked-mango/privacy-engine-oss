"""cli.py's `rotate-subject-key` command -- against FakeVaultClient so
this runs unconditionally (real-Vault coverage is
tests/integration/test_vault_integration.py's
test_real_vault_rotate_subject_key_preserves_old_ciphertext_and_floors,
exercised through this codebase's functions rather than the CLI directly
-- the CLI layer itself is thin enough that this file's fake coverage is
the primary test of its own wiring)."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app
from privacy_engine.vault.erasure import ensure_subject_key
from privacy_engine.vault.fake import FakeVaultClient
from privacy_engine.vault.subject_keys import derive_subject_key_name

runner = CliRunner()
_NAMING_KEY = "test-key-not-a-secret-cli-rotate-naming"


@pytest.fixture(autouse=True)
def _naming_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")


def test_rotate_subject_key_advances_the_version(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)

    result = runner.invoke(
        app,
        [
            "rotate-subject-key",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "subject-42",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "version 2" in result.output
    assert client.read_key_config(name=key_name).latest_version == 2


def test_rotate_subject_key_does_not_require_an_operator(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unlike detokenise, no PRIVACY_ENGINE_OPERATOR is required --
    rotation never discloses a subject's data (docs/adr/0029)."""
    monkeypatch.delenv("PRIVACY_ENGINE_OPERATOR", raising=False)
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)
    key_name = derive_subject_key_name("subject-42", key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)

    result = runner.invoke(
        app,
        ["rotate-subject-key", "--domain-pack", "test_pack", "--subject-id", "subject-42"],
    )
    assert result.exit_code == 0, result.output


def test_rotate_subject_key_on_a_nonexistent_subject_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeVaultClient()
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: client)

    result = runner.invoke(
        app,
        [
            "rotate-subject-key",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            "never-created-subject",
        ],
    )
    assert result.exit_code == 1
    assert "error:" in result.output


def test_rotate_subject_key_without_naming_key_env_var_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", raising=False)
    monkeypatch.setattr("privacy_engine.cli.resolve_vault_client", lambda: FakeVaultClient())

    result = runner.invoke(
        app,
        ["rotate-subject-key", "--domain-pack", "test_pack", "--subject-id", "subject-42"],
    )
    assert result.exit_code == 1
    assert "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK" in result.output
