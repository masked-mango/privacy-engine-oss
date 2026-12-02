from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.transforms.pseudonymise import pseudonymise_value

_values = st.text(min_size=1, max_size=50)
_keys = st.binary(min_size=16, max_size=32)


@given(value=_values, key=_keys)
def test_deterministic_across_repeated_calls(value: str, key: bytes) -> None:
    assert pseudonymise_value(value, key=key) == pseudonymise_value(value, key=key)


@given(value=_values, key_a=_keys, key_b=_keys)
def test_key_separating(value: str, key_a: bytes, key_b: bytes) -> None:
    if key_a == key_b:
        return
    token_a = pseudonymise_value(value, key=key_a)
    token_b = pseudonymise_value(value, key=key_b)
    assert token_a != token_b


@given(value=st.text(min_size=8, max_size=50), key=_keys)
def test_token_is_not_derivable_from_input(value: str, key: bytes) -> None:
    """value not in token is only a meaningful check for values long
    enough that a coincidental substring match is implausible -- a
    single-character value like "0" will trivially appear somewhere in
    almost any 16+ char hex token by chance, which is not a derivability
    violation. min_size=8 keeps this a real assertion, not noise (mirrors
    the same false-positive lesson already learned in the Phase 0 leakage
    tests)."""
    token = pseudonymise_value(value, key=key)
    assert token is not None
    assert token != value
    assert value not in token
    assert token not in value


@given(value=_values, key=_keys)
def test_token_length_matches_configured_length(value: str, key: bytes) -> None:
    for length in (2, 8, 16, 32, 64):
        token = pseudonymise_value(value, key=key, token_length=length)
        assert token is not None
        assert len(token) == length
