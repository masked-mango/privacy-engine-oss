import random

import pytest

from privacy_engine.transforms.pseudonymise import (
    DEFAULT_TOKEN_LENGTH,
    pseudonymise_value,
)

TEST_KEY = b"test-key-not-a-secret"  # obviously fake, per CLAUDE.md section 11


def test_null_in_null_out() -> None:
    assert pseudonymise_value(None, key=TEST_KEY) is None


def test_default_token_length_is_16_hex_chars() -> None:
    assert DEFAULT_TOKEN_LENGTH == 16
    token = pseudonymise_value("value", key=TEST_KEY)
    assert token is not None
    assert len(token) == 16


@pytest.mark.parametrize("token_length", [0, 1, 3, 65, 66, -2])
def test_invalid_token_length_rejected(token_length: int) -> None:
    with pytest.raises(ValueError, match="token_length"):
        pseudonymise_value("value", key=TEST_KEY, token_length=token_length)


@pytest.mark.parametrize("token_length", [2, 16, 32, 64])
def test_valid_token_lengths_accepted(token_length: int) -> None:
    token = pseudonymise_value("value", key=TEST_KEY, token_length=token_length)
    assert token is not None
    assert len(token) == token_length


def test_canonicalisation_whitespace_and_case_collapse_to_one_token() -> None:
    a = pseudonymise_value("Isha Nema", key=TEST_KEY)
    b = pseudonymise_value("  isha nema  ", key=TEST_KEY)
    assert a == b


def test_canonicalisation_is_nfkc() -> None:
    # A precomposed and a decomposed form of the same accented character
    # must canonicalise identically.
    precomposed = "café"  # é as a single codepoint
    decomposed = "café"  # e + combining acute accent
    assert pseudonymise_value(precomposed, key=TEST_KEY) == pseudonymise_value(
        decomposed, key=TEST_KEY
    )


def test_different_key_produces_different_token() -> None:
    a = pseudonymise_value("value", key=b"key-one-long-enough")
    b = pseudonymise_value("value", key=b"key-two-long-enough")
    assert a != b


def test_same_value_and_key_is_deterministic() -> None:
    a = pseudonymise_value("value", key=TEST_KEY)
    b = pseudonymise_value("value", key=TEST_KEY)
    assert a == b


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Isha Nema", "0884dd082d3fb403"),
        ("  isha nema  ", "0884dd082d3fb403"),  # canonicalised: same token
        ("José García", "3a8ab418464c8acf"),  # NFKC, non-ASCII fine
        ("EMP-00417", "35c993f56aa739ca"),
        ("isha@example.com", "beac354e90d911b9"),
        ("ISHA@example.com", "beac354e90d911b9"),  # casefolded
        ("GB29NWBK60161331926819", "7170d74bd1f1a30d"),
    ],
)
def test_matches_verified_reference_output(value: str, expected: str) -> None:
    """Reproduces TRANSFORM_COVERAGE.md's worked examples exactly, with the
    same fake key it documents."""
    assert pseudonymise_value(value, key=TEST_KEY) == expected


def test_int_value_coerces_to_its_string_form() -> None:
    """Regression test: a policy/claim number is sometimes stored as a
    numeric dtype rather than a string in a given source. Polars'
    map_elements hands the RAW element straight through (a Python int for
    an Int64 column), and this used to crash with an unhandled
    TypeError inside unicodedata.normalize() instead of failing cleanly
    -- reproduced against a claims dataset's Int64
    policy_number column. The fix: coerce to str() before canonicalising,
    so an int and its string form produce the identical token."""
    assert pseudonymise_value(1887092825, key=TEST_KEY) == pseudonymise_value(
        "1887092825", key=TEST_KEY
    )


def test_float_and_bool_values_also_coerce() -> None:
    assert pseudonymise_value(3.14, key=TEST_KEY) == pseudonymise_value("3.14", key=TEST_KEY)
    assert pseudonymise_value(True, key=TEST_KEY) == pseudonymise_value("True", key=TEST_KEY)


def test_tiny_truncation_demonstrates_real_collisions() -> None:
    """CLAUDE.md section 8's warning made concrete: truncating a digest is
    a real collision surface, not a hypothetical one -- an explicit,
    tested decision, not an accident of a slice. At 4 hex chars (16 bits,
    65536 possible tokens), a birthday-bound calculation says ~2000
    distinct inputs collide with near certainty (expected collisions ~=
    2000*1999 / (2*65536) ~= 30). Seeded for determinism (CLAUDE.md
    section 4). This is why DEFAULT_TOKEN_LENGTH is 16 hex chars (64
    bits), not 4 -- the risk at a short length is demonstrated, not
    assumed away."""
    rng = random.Random(42)
    values = [f"synthetic-value-{rng.randrange(10**12)}" for _ in range(2000)]
    assert len(set(values)) == len(values), "generator must produce distinct inputs"

    tokens = [pseudonymise_value(v, key=TEST_KEY, token_length=4) for v in values]
    assert len(set(tokens)) < len(tokens), (
        "expected at least one collision among 2000 distinct inputs at a 16-bit "
        "token length -- if this fails, re-check the birthday-bound assumption"
    )
