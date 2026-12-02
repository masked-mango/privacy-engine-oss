"""Property tests for FakeVaultClient's determinism, context-separation,
and reversibility -- the same invariants
tests/property/test_pseudonymise_properties.py pins for the HMAC
mechanism, now for the Vault transit mechanism (docs/adr/0025,
docs/adr/0026).
"""

from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.vault.fake import FakeVaultClient

_plaintexts = st.binary(min_size=0, max_size=100)
_contexts = st.binary(min_size=1, max_size=32)


@given(plaintext=_plaintexts, context=_contexts)
def test_deterministic_across_repeated_calls(plaintext: bytes, context: bytes) -> None:
    c = FakeVaultClient()
    c.create_convergent_key(name="k1")
    ct1 = c.encrypt_batch(name="k1", plaintexts=[plaintext], context=context)
    ct2 = c.encrypt_batch(name="k1", plaintexts=[plaintext], context=context)
    assert ct1 == ct2


@given(plaintext=_plaintexts, context_a=_contexts, context_b=_contexts)
def test_context_separating(plaintext: bytes, context_a: bytes, context_b: bytes) -> None:
    if context_a == context_b:
        return
    c = FakeVaultClient()
    c.create_convergent_key(name="k1")
    ct_a = c.encrypt_batch(name="k1", plaintexts=[plaintext], context=context_a)
    ct_b = c.encrypt_batch(name="k1", plaintexts=[plaintext], context=context_b)
    assert ct_a != ct_b


@given(plaintext=_plaintexts, context=_contexts)
def test_decrypt_always_inverts_encrypt(plaintext: bytes, context: bytes) -> None:
    c = FakeVaultClient()
    c.create_convergent_key(name="k1")
    ct = c.encrypt_batch(name="k1", plaintexts=[plaintext], context=context)
    pt = c.decrypt_batch(name="k1", ciphertexts=ct, context=context)
    assert pt == [plaintext]


@given(plaintexts=st.lists(_plaintexts, min_size=0, max_size=20), context=_contexts)
def test_batch_size_never_changes_the_result(plaintexts: list[bytes], context: bytes) -> None:
    """Batching is mandatory per PHASE_5_PLAN.md section 1.1 -- output
    must be batch-size-invariant, the same determinism property Phase 4
    proved for nlp.pipe. Here: encrypting one at a time vs. as one batch
    must produce identical ciphertext for each element."""
    c = FakeVaultClient()
    c.create_convergent_key(name="k1")
    batched = c.encrypt_batch(name="k1", plaintexts=plaintexts, context=context)
    one_at_a_time = [
        c.encrypt_batch(name="k1", plaintexts=[p], context=context)[0] for p in plaintexts
    ]
    assert batched == one_at_a_time
