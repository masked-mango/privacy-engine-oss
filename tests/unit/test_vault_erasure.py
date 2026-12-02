"""vault/erasure.py -- ensure_subject_key, erase_subject, and the startup
canary determinism check, against FakeVaultClient. Real-Vault
verification of the same behaviours is
tests/integration/test_vault_integration.py's job (PHASE_5_PLAN.md
section 1.4); this file tests THIS module's logic, not Vault's."""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import VaultConnectionError, VaultKeyConfigurationError
from privacy_engine.vault.erasure import (
    ensure_subject_key,
    erase_subject,
    rotate_subject_key,
    verify_vault_convergent_encryption_at_startup,
)
from privacy_engine.vault.fake import FakeVaultClient


def test_ensure_subject_key_creates_a_new_key() -> None:
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    config = c.read_key_config(name="subject-a")
    assert config.latest_version == 1


def test_ensure_subject_key_is_a_no_op_on_an_existing_key() -> None:
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    c.rotate_key(name="subject-a")
    ensure_subject_key(c, key_name="subject-a")
    assert c.read_key_config(name="subject-a").latest_version == 2


def test_erase_subject_destroys_every_prior_version() -> None:
    """docs/spikes/0001's Q5 sequence, exercised through this module."""
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    ct_v1 = c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")
    c.rotate_key(name="subject-a")
    ct_v2 = c.encrypt_batch(name="subject-a", plaintexts=[b"world"], context=b"ssn")

    erase_subject(c, key_name="subject-a")

    with pytest.raises(VaultConnectionError):
        c.decrypt_batch(name="subject-a", ciphertexts=ct_v1, context=b"ssn")
    with pytest.raises(VaultConnectionError):
        c.decrypt_batch(name="subject-a", ciphertexts=ct_v2, context=b"ssn")


def test_erase_subject_is_permanent_not_just_access_controlled() -> None:
    """Distinguishes erase_subject from a bare min_decryption_version
    raise (docs/spikes/0001 finding 5 vs 6): the floor cannot be lowered
    back afterward."""
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")

    erase_subject(c, key_name="subject-a")

    with pytest.raises(VaultConnectionError):
        c.update_key_config(name="subject-a", min_decryption_version=1)


def test_erase_subject_does_not_affect_a_different_subject() -> None:
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    ensure_subject_key(c, key_name="subject-b")
    c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")
    ct_b = c.encrypt_batch(name="subject-b", plaintexts=[b"world"], context=b"ssn")

    erase_subject(c, key_name="subject-a")

    pt_b = c.decrypt_batch(name="subject-b", ciphertexts=ct_b, context=b"ssn")
    assert pt_b == [b"world"]


def test_erase_subject_on_a_nonexistent_key_raises() -> None:
    c = FakeVaultClient()
    with pytest.raises(VaultConnectionError):
        erase_subject(c, key_name="never-created")


def test_rotate_subject_key_advances_the_version_used_for_new_encryption() -> None:
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    ct_v1 = c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")
    assert ct_v1[0].startswith("vault:v1:")

    rotate_subject_key(c, key_name="subject-a")

    ct_v2 = c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")
    assert ct_v2[0].startswith("vault:v2:")


def test_rotate_subject_key_does_not_affect_old_ciphertext_decryptability() -> None:
    """Rotation alone is proactive hygiene, not erasure -- everything
    encrypted before it must remain fully readable afterward, unlike
    erase_subject (docs/adr/0029)."""
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    ct_v1 = c.encrypt_batch(name="subject-a", plaintexts=[b"hello"], context=b"ssn")

    rotate_subject_key(c, key_name="subject-a")

    pt = c.decrypt_batch(name="subject-a", ciphertexts=ct_v1, context=b"ssn")
    assert pt == [b"hello"]


def test_rotate_subject_key_does_not_touch_version_floors() -> None:
    """Distinguishes rotate_subject_key from erase_subject structurally:
    rotation must never raise min_decryption_version/min_encryption_version
    or set min_available_version -- only erase_subject does that."""
    c = FakeVaultClient()
    ensure_subject_key(c, key_name="subject-a")
    before = c.read_key_config(name="subject-a")

    rotate_subject_key(c, key_name="subject-a")

    after = c.read_key_config(name="subject-a")
    assert after.latest_version == before.latest_version + 1
    assert after.min_decryption_version == before.min_decryption_version
    assert after.min_encryption_version == before.min_encryption_version
    assert after.min_available_version == before.min_available_version == 0


def test_rotate_subject_key_on_a_nonexistent_key_raises() -> None:
    c = FakeVaultClient()
    with pytest.raises(VaultConnectionError):
        rotate_subject_key(c, key_name="never-created")


def test_startup_check_passes_for_a_default_fake_client() -> None:
    c = FakeVaultClient()  # default_convergent_encryption_version=-1
    verify_vault_convergent_encryption_at_startup(c)  # must not raise


def test_startup_check_passes_for_version_3() -> None:
    c = FakeVaultClient(default_convergent_encryption_version=3)
    verify_vault_convergent_encryption_at_startup(c)  # must not raise


def test_startup_check_rejects_a_misconfigured_vault() -> None:
    c = FakeVaultClient(default_convergent_encryption_version=1)
    with pytest.raises(VaultKeyConfigurationError):
        verify_vault_convergent_encryption_at_startup(c)


def test_startup_check_reuses_the_canary_key_across_calls() -> None:
    """The canary must not accumulate a new key every run -- ensure_subject_key's
    no-op-on-existing behaviour applies to it exactly like any subject key."""
    c = FakeVaultClient()
    verify_vault_convergent_encryption_at_startup(c)
    c.rotate_key(name="_privacy_engine_startup_canary")
    verify_vault_convergent_encryption_at_startup(c)  # must not raise, must not reset
    assert c.read_key_config(name="_privacy_engine_startup_canary").latest_version == 2
