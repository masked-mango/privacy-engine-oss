"""HMAC-SHA256 pseudonymisation.

The one documented row-wise exception to "transforms are pure Polars
expressions" (CLAUDE.md section 5) -- Polars has no native HMAC.
pl.Expr.hash() exists but is a fast, non-cryptographic hash: seeded, not
keyed, with no cross-version stability guarantee. Using it here would be a
security defect, not an optimisation. So this uses map_elements with an
explicit return_dtype. Measured: ~3.4us/row (200k rows in 0.68s) -- roughly
3.4s per million rows, acceptable, and the only row-wise transform
permitted. See docs/adr/0006.

hashlib.hmac does not exist (verified: hasattr(hashlib, "hmac") is False on
Python 3.11+) -- the correct API is hmac.new(key, msg, hashlib.sha256).
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata

import polars as pl

from privacy_engine.core.models import Classification

DEFAULT_TOKEN_LENGTH = 16
"""Hex characters kept from the 64-char (256-bit) digest = 64 bits of
token. Matches TRANSFORM_COVERAGE.md's verified reference output exactly
('Isha Nema' -> a 16-hex-char token). CLAUDE.md section 8 requires this be
an explicit, documented decision with a computed collision probability --
not a default chosen to make the question go away. Birthday-bound collision
probability at 64 bits: P ~= n^2 / 2^65. For n=1,000,000 tokens,
P ~= 10^12 / 2^65 ~= 2.7e-8 -- small at the scale either current domain
pack actually operates at (hundreds to low thousands of subjects). See
docs/adr/0007 for the full math and for why token_length stays fully
configurable per rule (a security-conscious deployment can choose 32+).
"""


def _canonicalise(value: str) -> str:
    """NFKC normalise, strip, casefold -- applied in exactly one place
    before hashing (CLAUDE.md section 4). The same identifier with a
    trailing space or different case must produce the same token, or two
    identities have been silently created for one subject."""
    return unicodedata.normalize("NFKC", value).strip().casefold()


def pseudonymise_value(
    value: str | int | float | bool | None,
    *,
    key: bytes,
    token_length: int = DEFAULT_TOKEN_LENGTH,
) -> str | None:
    """Null in, null out -- the null itself is never hashed.

    A field that conceptually holds an identifier (a policy number, an
    employee id) is sometimes stored as a numeric dtype in a given source
    rather than a string -- "1887092825" and 1887092825 are the same
    identifier. Non-string, non-null scalars are coerced to their
    canonical Python str() form before canonicalising, so the same
    logical value always produces the same token regardless of which
    dtype a particular source happened to store it as. This is an
    explicit, single-point coercion (CLAUDE.md section 9: "type coercion
    is explicit"), not an implicit cast buried in a library call.

    token_length is hex characters kept from the digest, left-truncated;
    must be even and in [2, 64]. Determinism: same value + same key ->
    same token, forever. Key-separation: same value + different key ->
    different token (the property that makes per-domain-pack key scoping,
    config/keys.py, meaningful).
    """
    if value is None:
        return None
    if not (2 <= token_length <= 64 and token_length % 2 == 0):
        raise ValueError(f"token_length must be even and in [2, 64], got {token_length}")
    canonical = _canonicalise(value if isinstance(value, str) else str(value))
    digest = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:token_length]


def pseudonymise_expr(
    column: str, *, key: bytes, token_length: int = DEFAULT_TOKEN_LENGTH
) -> pl.Expr:
    """The production path -- map_elements is the one documented exception
    to expression-native transforms (see module docstring)."""
    return (
        pl.col(column)
        .map_elements(
            lambda v: pseudonymise_value(v, key=key, token_length=token_length),
            return_dtype=pl.Utf8,
        )
        .alias(column)
    )


class PseudonymiseTransform:
    """Transform protocol adapter.

    config: {'key': bytes (injected by orchestrator from
    config/keys.py, never present in transform_config.yaml),
    'token_length': int (optional, defaults to DEFAULT_TOKEN_LENGTH)}.
    """

    @property
    def name(self) -> str:
        return "pseudonymise"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        key = config["key"]
        if not isinstance(key, bytes):
            raise TypeError(f"pseudonymise config['key'] must be bytes, got {type(key)!r}")
        token_length_raw = config.get("token_length", DEFAULT_TOKEN_LENGTH)
        if not isinstance(token_length_raw, int):
            raise TypeError(
                f"pseudonymise config['token_length'] must be int, got {type(token_length_raw)!r}"
            )
        exprs = [
            pseudonymise_expr(c.field_name, key=key, token_length=token_length_raw)
            for c in classifications
        ]
        return data.with_columns(exprs)
