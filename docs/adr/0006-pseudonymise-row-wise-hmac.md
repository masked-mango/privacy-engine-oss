# 0006 — `pseudonymise` is the one row-wise (`map_elements`) transform

## Context

`CLAUDE.md` section 5 requires every transform to be a pure Polars
expression — no `map_elements`, no row-wise Python callbacks — because a
Python UDF per row dominates the profile at scale. `pseudonymise` cannot
meet that: it needs HMAC-SHA256, and Polars has no native HMAC.
`pl.Expr.hash()` exists but is a fast, non-cryptographic hash — seeded, not
keyed, with no cross-version stability guarantee. Using it for
pseudonymisation would be a security defect (an attacker who learns the
seed can invert or correlate tokens), not a performance optimisation.

## Decision

`pseudonymise_expr()` uses `pl.col(column).map_elements(..., return_dtype=
pl.Utf8)`, calling the same `pseudonymise_value()` scalar function per row.
This is the **one documented exception** to "every transform stays
expression-native" — every other transform (`generalise_age`,
`generalise_numeric_band`, `generalise_structured_code`, `generalise_date`)
builds real Polars expressions with no per-row Python callback.

Measured cost (Python 3.12, this machine): ~3.4µs/row for the HMAC + NFKC
canonicalisation path, so roughly 3.4s per million rows — acceptable for a
single-column identifier transform, and the golden dataset (100–24 rows)
completes it in well under a millisecond.

## Alternatives considered

- **`pl.Expr.hash()`**: rejected outright — not cryptographically keyed,
  security defect, not a performance trade-off worth making.
- **A custom Rust/Polars plugin implementing keyed HMAC as a native
  expression**: would remove the `map_elements` exception entirely, but is
  real infrastructure investment out of proportion to Phase 1's scope (a
  handful of identifier columns per domain pack). Revisit if profiling on
  a production-scale dataset ever shows this transform as the bottleneck —
  not speculatively now.

## Consequences

- `pseudonymise_expr()` and `PseudonymiseTransform.apply()` are the only
  places in `transforms/` that call `map_elements`; the architecture test
  suite doesn't currently enforce "grep for map_elements outside
  pseudonymise.py" mechanically, but any reviewer can `grep -r
  map_elements src/privacy_engine/transforms/` and expect exactly one hit.
- If a later phase needs a second row-wise transform for a genuine reason
  (not a shortcut), that decision should get its own ADR, not silently
  extend "pseudonymise is the exception" into "row-wise transforms are
  fine now."
