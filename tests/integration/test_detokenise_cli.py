"""Real dev-mode Vault coverage for the `detokenise` CLI command
(cli.py) -- PHASE_5_PLAN.md section 1.4's "at least one real integration
test" standard, applied to the CLI entry point specifically (fast,
FakeVaultClient-backed coverage of the same command is
tests/unit/test_cli_detokenise.py).

Skipped (not failed) without PRIVACY_ENGINE_VAULT_ADDR/_TOKEN -- see
docs/spikes/0001-vault-key-destruction.md's setup instructions.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privacy_engine.cli import app
from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.erasure import ensure_subject_key
from privacy_engine.vault.subject_keys import derive_subject_key_name

_vault_configured = bool(
    os.environ.get("PRIVACY_ENGINE_VAULT_ADDR") and os.environ.get("PRIVACY_ENGINE_VAULT_TOKEN")
)
pytestmark = pytest.mark.skipif(
    not _vault_configured,
    reason="requires a real dev-mode Vault: set PRIVACY_ENGINE_VAULT_ADDR and "
    "PRIVACY_ENGINE_VAULT_TOKEN (see docs/spikes/0001-vault-key-destruction.md)",
)

runner = CliRunner()
_NAMING_KEY = "test-key-not-a-secret-cli-integration-naming"


@pytest.fixture
def subject_id() -> str:
    return f"cli-integration-test-not-a-real-subject-{uuid.uuid4().hex[:12]}"


def test_detokenise_cli_round_trips_against_real_vault(
    subject_id: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_OPERATOR", "i.ema")
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TEST_PACK", _NAMING_KEY)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")

    client = resolve_vault_client()
    key_name = derive_subject_key_name(subject_id, key=_NAMING_KEY.encode("utf-8"))
    ensure_subject_key(client, key_name=key_name)
    (ct,) = client.encrypt_batch(name=key_name, plaintexts=[b"a-real-dsar-value"], context=b"ssn")
    audit_path = tmp_path / "audit.jsonl"

    result = runner.invoke(
        app,
        [
            "detokenise",
            "--domain-pack",
            "test_pack",
            "--subject-id",
            subject_id,
            "--field-name",
            "ssn",
            "--ciphertext",
            ct,
            "--audit-log-path",
            str(audit_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "a-real-dsar-value"

    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["payload"]["subject_key_name"] == key_name
    assert subject_id not in json.dumps(entry)
