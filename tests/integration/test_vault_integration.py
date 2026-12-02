"""The real dev-mode Vault integration test PHASE_5_PLAN.md section 1.4
requires: "at least one real dev-mode Vault integration test, exactly
analogous to Phase 4's un-mocked Presidio path -- heavy mocking passes
happily while the real integration is broken."

Skipped (not failed) when PRIVACY_ENGINE_VAULT_ADDR/_TOKEN are not set --
this test needs a real, running Vault dev server (`vault server -dev`)
with the transit secrets engine enabled, matching
docs/spikes/0001-vault-key-destruction.md's own setup instructions. CI/
most local runs will not have this; the FakeVaultClient suite
(tests/unit/test_vault_fake.py, tests/property/test_vault_fake_properties.py)
is what runs unconditionally and is what this test's own construction was
validated against, line for line, on a real Vault before being committed.

Never run against a Vault holding real key material: it creates and
destroys transit keys.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import uuid
from pathlib import Path

import pytest

from privacy_engine.core.errors import VaultConnectionError, VaultKeyConfigurationError
from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.determinism import verify_convergent_v3_or_vestigial
from privacy_engine.vault.detokenise import detokenise
from privacy_engine.vault.erasure import (
    ensure_subject_key,
    erase_subject,
    erase_subject_with_audit,
    rotate_subject_key,
    verify_vault_convergent_encryption_at_startup,
)
from privacy_engine.vault.subject_keys import derive_subject_key_name

_vault_configured = bool(
    os.environ.get("PRIVACY_ENGINE_VAULT_ADDR") and os.environ.get("PRIVACY_ENGINE_VAULT_TOKEN")
)
pytestmark = pytest.mark.skipif(
    not _vault_configured,
    reason="requires a real dev-mode Vault: set PRIVACY_ENGINE_VAULT_ADDR and "
    "PRIVACY_ENGINE_VAULT_TOKEN (see docs/spikes/0001-vault-key-destruction.md)",
)


@pytest.fixture
def key_name() -> str:
    # Obviously-fake, per CLAUDE.md section 11 -- and unique per test run
    # so parallel/repeated runs against the same dev Vault never collide.
    return f"integration-test-not-a-real-subject-{uuid.uuid4().hex[:12]}"


def test_real_vault_key_passes_the_startup_determinism_check(key_name: str) -> None:
    """The exact check docs/adr/0026 specifies, against a real key --
    confirms the fake's -1-is-safe behaviour was not a fake-only fiction."""
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)
    config = client.read_key_config(name=key_name)
    verify_convergent_v3_or_vestigial(config)  # must not raise


def test_real_vault_encryption_is_deterministic_and_context_separating(key_name: str) -> None:
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)

    ct1 = client.encrypt_batch(name=key_name, plaintexts=[b"hello world"], context=b"ctx-a")
    ct2 = client.encrypt_batch(name=key_name, plaintexts=[b"hello world"], context=b"ctx-a")
    assert ct1 == ct2

    ct3 = client.encrypt_batch(name=key_name, plaintexts=[b"hello world"], context=b"ctx-b")
    assert ct1 != ct3

    pt = client.decrypt_batch(name=key_name, ciphertexts=ct1, context=b"ctx-a")
    assert pt == [b"hello world"]


def test_real_vault_rotation_preserves_old_ciphertext_decryptability(key_name: str) -> None:
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)
    ct = client.encrypt_batch(name=key_name, plaintexts=[b"hello"], context=b"ctx-a")
    client.rotate_key(name=key_name)
    pt = client.decrypt_batch(name=key_name, ciphertexts=ct, context=b"ctx-a")
    assert pt == [b"hello"]


def test_real_vault_min_decryption_version_is_reversible_access_control(key_name: str) -> None:
    """docs/spikes/0001 finding 5, re-verified through this codebase's own
    client, not just the spike's ad hoc script."""
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)
    ct = client.encrypt_batch(name=key_name, plaintexts=[b"hello"], context=b"ctx-a")
    client.rotate_key(name=key_name)

    client.update_key_config(name=key_name, min_decryption_version=2)
    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=ct, context=b"ctx-a")

    client.update_key_config(name=key_name, min_decryption_version=1)
    pt = client.decrypt_batch(name=key_name, ciphertexts=ct, context=b"ctx-a")
    assert pt == [b"hello"]


def test_real_vault_trim_is_permanent_and_scoped_to_the_trimmed_version(key_name: str) -> None:
    """docs/spikes/0001 findings 6 and 7, re-verified through this
    codebase's own client -- the mechanism ADR 0025 selected."""
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)
    ct = client.encrypt_batch(name=key_name, plaintexts=[b"erase-me"], context=b"ctx-a")
    client.rotate_key(name=key_name)
    client.rotate_key(name=key_name)
    client.update_key_config(name=key_name, min_decryption_version=2, min_encryption_version=3)
    client.trim_key(name=key_name, min_available_version=2)

    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=ct, context=b"ctx-a")
    with pytest.raises(VaultConnectionError):
        client.update_key_config(name=key_name, min_decryption_version=1)

    # blast radius: a different subject's value on the surviving version
    # must remain fully readable.
    ct_survivor = client.encrypt_batch(name=key_name, plaintexts=[b"still here"], context=b"ctx-b")
    pt_survivor = client.decrypt_batch(name=key_name, ciphertexts=ct_survivor, context=b"ctx-b")
    assert pt_survivor == [b"still here"]


def test_real_vault_wrong_context_decryption_is_refused(key_name: str) -> None:
    client = resolve_vault_client()
    client.create_convergent_key(name=key_name)
    ct = client.encrypt_batch(name=key_name, plaintexts=[b"hello"], context=b"ctx-a")
    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=ct, context=b"ctx-b")


def test_connecting_with_a_bad_token_fails_closed() -> None:
    from privacy_engine.vault.hvac_client import HvacVaultClient

    addr = os.environ["PRIVACY_ENGINE_VAULT_ADDR"]
    with pytest.raises(VaultConnectionError):
        HvacVaultClient(url=addr, token="not-the-real-token-obviously-wrong")


def test_real_vault_ensure_subject_key_is_idempotent(key_name: str) -> None:
    """vault/erasure.py's ensure_subject_key, against real Vault's own
    create-on-existing no-op (verified directly against this dev
    instance: latest_version survives a repeated create unchanged)."""
    client = resolve_vault_client()
    ensure_subject_key(client, key_name=key_name)
    client.rotate_key(name=key_name)
    ensure_subject_key(client, key_name=key_name)
    assert client.read_key_config(name=key_name).latest_version == 2


def test_real_vault_erase_subject_is_genuine_backup_surviving_erasure(key_name: str) -> None:
    """vault/erasure.py's erase_subject end to end, against real Vault --
    docs/spikes/0001's Q5 findings, exercised through this codebase's own
    erasure function rather than the spike's ad hoc script."""
    client = resolve_vault_client()
    ensure_subject_key(client, key_name=key_name)
    ct_v1 = client.encrypt_batch(name=key_name, plaintexts=[b"first value"], context=b"ssn")
    client.rotate_key(name=key_name)
    ct_v2 = client.encrypt_batch(name=key_name, plaintexts=[b"second value"], context=b"ssn")

    erase_subject(client, key_name=key_name)

    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=ct_v1, context=b"ssn")
    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=key_name, ciphertexts=ct_v2, context=b"ssn")
    # Permanent, not merely access-controlled: the floor cannot be lowered back.
    with pytest.raises(VaultConnectionError):
        client.update_key_config(name=key_name, min_decryption_version=1)


def test_real_vault_erase_subject_does_not_affect_a_different_subject(key_name: str) -> None:
    client = resolve_vault_client()
    other_key_name = f"{key_name}-other"
    ensure_subject_key(client, key_name=key_name)
    ensure_subject_key(client, key_name=other_key_name)
    client.encrypt_batch(name=key_name, plaintexts=[b"erase me"], context=b"ssn")
    ct_survivor = client.encrypt_batch(
        name=other_key_name, plaintexts=[b"leave me alone"], context=b"ssn"
    )

    erase_subject(client, key_name=key_name)

    pt_survivor = client.decrypt_batch(name=other_key_name, ciphertexts=ct_survivor, context=b"ssn")
    assert pt_survivor == [b"leave me alone"]


def test_real_vault_startup_canary_check_passes(key_name: str) -> None:
    """vault/erasure.py's verify_vault_convergent_encryption_at_startup
    against real Vault -- confirms the canary-key indirection produces
    the same verdict verify_convergent_v3_or_vestigial gives a directly
    created subject key (test_real_vault_key_passes_the_startup_
    determinism_check above)."""
    client = resolve_vault_client()
    verify_vault_convergent_encryption_at_startup(client)  # must not raise


def test_startup_check_rejects_a_key_created_without_convergent_mode(key_name: str) -> None:
    """A key NOT created via create_convergent_key -- e.g. a plain
    (non-convergent) transit key -- must fail docs/adr/0026's check, not
    be silently accepted."""
    import hvac

    client = resolve_vault_client()
    raw = hvac.Client(
        url=os.environ["PRIVACY_ENGINE_VAULT_ADDR"], token=os.environ["PRIVACY_ENGINE_VAULT_TOKEN"]
    )
    raw.secrets.transit.create_key(name=key_name)  # no convergent_encryption, no derived
    config = client.read_key_config(name=key_name)
    with pytest.raises(VaultKeyConfigurationError):
        verify_convergent_v3_or_vestigial(config)


def test_real_vault_reversible_encrypt_transform_round_trips_and_survives_erasure(
    key_name: str,
) -> None:
    """ReversibleEncryptTransform (transforms/tokenize.py) end to end
    against real Vault: encrypt through the transform, decrypt directly
    via the client to confirm it round-trips, then erase the subject and
    confirm the ciphertext the transform produced is genuinely dead --
    the same real-Vault standard every other mechanism claim in this
    suite is held to."""
    import polars as pl

    from privacy_engine.transforms.tokenize import ReversibleEncryptTransform

    naming_key = b"test-key-not-a-secret-integration-naming"
    subject_id = key_name  # reuse the unique per-test fixture value as the subject id
    frame = pl.DataFrame({"subject_id": [subject_id], "ssn": ["111-22-3333"]}).lazy()
    from privacy_engine.core.models import Category, Classification

    classification = Classification(
        field_name="ssn",
        categories=[Category.DIRECT_IDENTIFIER],
        matched_rules=["some_rule"],
        matched_patterns=["some_pattern"],
        domain_pack="test",
        confidence=1.0,
    )
    client = resolve_vault_client()
    config: dict[str, object] = {
        "client": client,
        "naming_key": naming_key,
        "subject_id_column": "subject_id",
    }
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[classification], config=config)
        .collect()
    )
    ciphertext = result["ssn"].to_list()[0]
    assert ciphertext is not None

    vault_key_name = derive_subject_key_name(subject_id, key=naming_key)
    pt = client.decrypt_batch(name=vault_key_name, ciphertexts=[ciphertext], context=b"ssn")
    assert pt == [b"111-22-3333"]

    erase_subject(client, key_name=vault_key_name)

    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=vault_key_name, ciphertexts=[ciphertext], context=b"ssn")


def test_real_vault_detokenise_round_trips_and_writes_an_audit_entry(
    key_name: str, tmp_path: Path
) -> None:
    """vault/detokenise.py end to end against real Vault -- audit-before-
    decrypt, exercised through this codebase's own function rather than
    calling encrypt/decrypt_batch directly the way the earlier tests in
    this file do."""
    naming_key = b"test-key-not-a-secret-detokenise-integration"
    client = resolve_vault_client()
    vault_key_name = derive_subject_key_name(key_name, key=naming_key)
    ensure_subject_key(client, key_name=vault_key_name)
    (ciphertext,) = client.encrypt_batch(
        name=vault_key_name, plaintexts=[b"a real dsar value"], context=b"ssn"
    )
    audit_path = tmp_path / "audit.jsonl"

    result = detokenise(
        client=client,
        naming_key=naming_key,
        subject_id=key_name,
        field_name="ssn",
        ciphertexts=[ciphertext],
        operator="i.ema",
        audit_log_destination=audit_path,
        now=dt.datetime.now(dt.UTC),
    )
    assert result == [b"a real dsar value"]

    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["payload"]["subject_key_name"] == vault_key_name
    assert entry["operator"] == "i.ema"
    assert key_name not in json.dumps(entry)


def test_real_vault_detokenise_after_erasure_fails_closed(key_name: str, tmp_path: Path) -> None:
    naming_key = b"test-key-not-a-secret-detokenise-integration"
    client = resolve_vault_client()
    vault_key_name = derive_subject_key_name(key_name, key=naming_key)
    ensure_subject_key(client, key_name=vault_key_name)
    (ciphertext,) = client.encrypt_batch(
        name=vault_key_name, plaintexts=[b"erase me"], context=b"ssn"
    )
    erase_subject(client, key_name=vault_key_name)

    with pytest.raises(VaultConnectionError):
        detokenise(
            client=client,
            naming_key=naming_key,
            subject_id=key_name,
            field_name="ssn",
            ciphertexts=[ciphertext],
            operator="i.ema",
            audit_log_destination=tmp_path / "audit.jsonl",
            now=dt.datetime.now(dt.UTC),
        )


def test_real_vault_rotate_subject_key_preserves_old_ciphertext_and_floors(key_name: str) -> None:
    """vault/erasure.py's rotate_subject_key against real Vault: new
    encryptions use the new version, old ciphertext stays decryptable,
    and -- unlike erase_subject -- no floor is ever touched."""
    client = resolve_vault_client()
    ensure_subject_key(client, key_name=key_name)
    ct_v1 = client.encrypt_batch(name=key_name, plaintexts=[b"before rotation"], context=b"ssn")
    before = client.read_key_config(name=key_name)

    rotate_subject_key(client, key_name=key_name)

    after = client.read_key_config(name=key_name)
    assert after.latest_version == before.latest_version + 1
    assert after.min_decryption_version == before.min_decryption_version
    assert after.min_encryption_version == before.min_encryption_version
    assert after.min_available_version == before.min_available_version == 0

    pt_v1 = client.decrypt_batch(name=key_name, ciphertexts=ct_v1, context=b"ssn")
    assert pt_v1 == [b"before rotation"]

    ct_v2 = client.encrypt_batch(name=key_name, plaintexts=[b"after rotation"], context=b"ssn")
    assert ct_v2[0].startswith(f"vault:v{after.latest_version}:")


def test_real_vault_erase_subject_with_audit_erases_and_writes_an_audit_entry(
    key_name: str, tmp_path: Path
) -> None:
    """vault/erasure.py's erase_subject_with_audit end to end against real
    Vault (docs/adr/0038) -- audit-before-erase, exercised through the
    operator-facing function `erase-subject` calls, mirroring
    test_real_vault_detokenise_round_trips_and_writes_an_audit_entry's
    exact shape for erasure instead of decryption."""
    naming_key = b"test-key-not-a-secret-erase-audit-integration"
    client = resolve_vault_client()
    vault_key_name = derive_subject_key_name(key_name, key=naming_key)
    ensure_subject_key(client, key_name=vault_key_name)
    (ciphertext,) = client.encrypt_batch(
        name=vault_key_name, plaintexts=[b"a real dsar value"], context=b"ssn"
    )
    audit_path = tmp_path / "audit.jsonl"

    result = erase_subject_with_audit(
        client=client,
        naming_key=naming_key,
        subject_id=key_name,
        operator="i.ema",
        audit_log_destination=audit_path,
        now=dt.datetime.now(dt.UTC),
    )
    assert result == vault_key_name

    entry = json.loads(audit_path.read_text().splitlines()[0])
    assert entry["event_type"] == "erasure"
    assert entry["payload"]["subject_key_name"] == vault_key_name
    assert entry["operator"] == "i.ema"
    assert key_name not in json.dumps(entry)

    with pytest.raises(VaultConnectionError):
        client.decrypt_batch(name=vault_key_name, ciphertexts=[ciphertext], context=b"ssn")
