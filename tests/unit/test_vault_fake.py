"""FakeVaultClient -- unit coverage for every behaviour
docs/spikes/0001-vault-key-destruction.md verified against a real Vault
(PHASE_5_PLAN.md section 1.4: fake client for fast unit tests). Not
testing Vault's own cryptography (already verified once, against the
real thing, in the spike) -- testing that THIS state machine reproduces
the specific properties the rest of the engine depends on.
"""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import VaultConnectionError
from privacy_engine.vault.fake import FakeVaultClient


def _client() -> FakeVaultClient:
    return FakeVaultClient()


def test_encryption_is_deterministic_for_same_key_context_plaintext() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct1 = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    ct2 = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    assert ct1 == ct2


def test_different_context_produces_different_ciphertext() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct_a = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    ct_b = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-b")
    assert ct_a != ct_b


def test_decrypt_inverts_encrypt() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello world"], context=b"ctx-a")
    pt = c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    assert pt == [b"hello world"]


def test_batch_preserves_order_and_length() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    plaintexts = [b"a", b"bb", b"ccc", b""]
    ct = c.encrypt_batch(name="k1", plaintexts=plaintexts, context=b"ctx-a")
    assert len(ct) == len(plaintexts)
    pt = c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    assert pt == plaintexts


def test_ciphertext_carries_a_vault_style_version_prefix() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    assert ct[0].startswith("vault:v1:")


def test_rotation_keeps_old_ciphertext_decryptable() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    c.rotate_key(name="k1")
    pt = c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    assert pt == [b"hello"]


def test_rotation_advances_the_version_used_for_new_encryption() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    ct_v1 = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    c.rotate_key(name="k1")
    ct_v2 = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    assert ct_v1[0].startswith("vault:v1:")
    assert ct_v2[0].startswith("vault:v2:")


def test_min_decryption_version_refuses_then_restores() -> None:
    """docs/spikes/0001 finding 5: min_decryption_version is access
    control, not destruction -- lowering it back restores decryption."""
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    c.rotate_key(name="k1")
    c.update_key_config(name="k1", min_decryption_version=2)
    with pytest.raises(VaultConnectionError):
        c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    c.update_key_config(name="k1", min_decryption_version=1)
    pt = c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    assert pt == [b"hello"]


def test_trim_is_permanent_even_after_lowering_the_floor() -> None:
    """docs/spikes/0001 finding 6: trim, unlike min_decryption_version, is
    NOT reversible -- the floor cannot even be lowered back below a
    trimmed version, let alone have decryption restored."""
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    c.rotate_key(name="k1")
    c.rotate_key(name="k1")
    c.update_key_config(name="k1", min_decryption_version=2, min_encryption_version=3)
    c.trim_key(name="k1", min_available_version=2)

    with pytest.raises(VaultConnectionError):
        c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-a")
    with pytest.raises(VaultConnectionError):
        c.update_key_config(name="k1", min_decryption_version=1)


def test_trim_blast_radius_is_scoped_to_the_trimmed_version_only() -> None:
    """docs/spikes/0001 finding 7: destroying one version must not affect
    a different subject's value on a surviving version of the same key."""
    c = _client()
    c.create_convergent_key(name="k1")
    c.rotate_key(name="k1")
    c.rotate_key(name="k1")
    c.update_key_config(name="k1", min_decryption_version=2, min_encryption_version=3)
    c.trim_key(name="k1", min_available_version=2)

    ct_surviving = c.encrypt_batch(name="k1", plaintexts=[b"other subject"], context=b"ctx-b")
    pt = c.decrypt_batch(name="k1", ciphertexts=ct_surviving, context=b"ctx-b")
    assert pt == [b"other subject"]


def test_trim_requires_both_floors_set_first() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    with pytest.raises(VaultConnectionError):
        c.trim_key(name="k1", min_available_version=1)


def test_update_key_config_rejects_min_encryption_version_not_greater_than_min_decryption() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    with pytest.raises(VaultConnectionError):
        c.update_key_config(name="k1", min_decryption_version=2, min_encryption_version=2)


def test_operations_on_a_nonexistent_key_raise() -> None:
    c = _client()
    with pytest.raises(VaultConnectionError):
        c.read_key_config(name="does-not-exist")
    with pytest.raises(VaultConnectionError):
        c.encrypt_batch(name="does-not-exist", plaintexts=[b"x"], context=b"ctx")
    with pytest.raises(VaultConnectionError):
        c.rotate_key(name="does-not-exist")


def test_default_convergent_encryption_version_matches_the_real_vault_spiked() -> None:
    c = FakeVaultClient()
    c.create_convergent_key(name="k1")
    cfg = c.read_key_config(name="k1")
    assert cfg.convergent_encryption_version == -1


def test_convergent_encryption_version_is_configurable_for_negative_path_tests() -> None:
    c = FakeVaultClient(default_convergent_encryption_version=1)
    c.create_convergent_key(name="k1")
    cfg = c.read_key_config(name="k1")
    assert cfg.convergent_encryption_version == 1


def test_read_key_config_reflects_convergent_and_derived() -> None:
    c = _client()
    c.create_convergent_key(name="k1")
    cfg = c.read_key_config(name="k1")
    assert cfg.name == "k1"
    assert cfg.convergent_encryption is True
    assert cfg.derived is True
    assert cfg.latest_version == 1
    assert cfg.min_decryption_version == 1
    assert cfg.min_encryption_version == 0
    assert cfg.min_available_version == 0


def test_empty_plaintext_still_separates_by_context() -> None:
    """Regression test: a pure XOR-keystream construction is empty for
    empty input regardless of context, which would make context
    indistinguishable on an empty value -- caught by
    tests/property/test_vault_fake_properties.py's context-separation
    property, and independently confirmed against a real dev Vault
    (AES-GCM's context/nonce-dependent auth tag exists even for empty
    plaintext)."""
    c = _client()
    c.create_convergent_key(name="k1")
    ct_a = c.encrypt_batch(name="k1", plaintexts=[b""], context=b"ctx-a")
    ct_b = c.encrypt_batch(name="k1", plaintexts=[b""], context=b"ctx-b")
    assert ct_a != ct_b


def test_decrypting_with_the_wrong_context_is_refused() -> None:
    """Verified against a real dev Vault: decrypting under a different
    context than the one used to encrypt fails with a message-
    authentication error, not silent garbage output (AEAD's
    authentication property)."""
    c = _client()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[b"hello"], context=b"ctx-a")
    with pytest.raises(VaultConnectionError):
        c.decrypt_batch(name="k1", ciphertexts=ct, context=b"ctx-b")


def test_create_convergent_key_on_an_existing_name_is_a_no_op() -> None:
    """Verified against a real dev Vault: re-issuing create on an
    existing key name does not reset it -- latest_version and every other
    field of the existing key survive unchanged. Load-bearing for
    vault/erasure.py's ensure_subject_key, called before every batch."""
    c = _client()
    c.create_convergent_key(name="k1")
    c.rotate_key(name="k1")
    c.rotate_key(name="k1")
    assert c.read_key_config(name="k1").latest_version == 3

    c.create_convergent_key(name="k1")
    assert c.read_key_config(name="k1").latest_version == 3


def test_two_independently_created_keys_never_collide() -> None:
    """A different key name is a different keystream entirely -- the
    per-subject key isolation crypto-shredding (docs/adr/0025) depends
    on."""
    c = _client()
    c.create_convergent_key(name="subject-a")
    c.create_convergent_key(name="subject-b")
    ct_a = c.encrypt_batch(name="subject-a", plaintexts=[b"same value"], context=b"ctx")
    ct_b = c.encrypt_batch(name="subject-b", plaintexts=[b"same value"], context=b"ctx")
    assert ct_a != ct_b
