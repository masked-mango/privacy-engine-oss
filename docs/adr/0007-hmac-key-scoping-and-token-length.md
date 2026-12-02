# 0007 — HMAC key scoping (per-domain-pack) and token length (16 hex / 64 bits)

## Context

`PHASE_BRIEFS.md`'s "settle before Phase 1 starts" list flagged key scoping
as expensive to change later, and `CLAUDE.md` section 8 requires the
digest-truncation length be an explicit, documented decision with a
computed collision probability — not an accident of a slice.

## Decision — key scoping: per-domain-pack

One HMAC key per domain pack, resolved from `PRIVACY_ENGINE_HMAC_KEY__
<PACK>` (`config/keys.py`), not a single global key and not per-recipient.
A global key would make the same real-world identifier pseudonymised in
two unrelated domain extracts (say, insurance and HR) produce the
**identical token**, making the two extracts linkable via that shared
token even though nothing else in either extract is shared. Per-recipient
scoping was considered but rejected for Phase 1: no "recipient" concept
exists yet (that's closer to a Phase 2 policy/purpose construct), so it
would be built on nothing.

## Decision — token length: 16 hex characters (64 bits) by default

The original draft of this design defaulted to 32 hex characters (128
bits), reasoning that `CLAUDE.md` section 8's warning about 16-hex/64-bit
truncation being "a real collision surface" meant 64 bits should be
avoided. That was corrected after `TRANSFORM_COVERAGE.md` was published
with **verified reference output** (`'Isha Nema' -> 0884dd082d3fb403`, 16
hex characters) explicitly stated as real, non-illustrative output from a
reference implementation. The default is now **16 hex characters (64
bits)**, matching that reference exactly.

This is not a contradiction of `CLAUDE.md` section 8's warning — the
warning's actual requirement is that the choice be *explicit and
documented with a computed collision probability*, not that a longer
default be picked to avoid the question. The birthday-bound collision
probability at 64 bits is `P ≈ n² / 2^65`. For `n = 1,000,000` tokens,
`P ≈ 10¹² / 2^65 ≈ 2.7×10⁻⁸` — negligible at the scale either current
domain pack actually operates at (hundreds to low thousands of subjects).
`token_length` stays fully configurable per rule in `transform_config.yaml`
— a deployment with tens of millions of subjects, or a lower risk
tolerance, can choose 32 or 64.

`transforms/property/test_pseudonymise_properties.py` (via
`tests/unit/test_pseudonymise.py::test_tiny_truncation_demonstrates_real_
collisions`) demonstrates real collisions at a deliberately tiny 4-hex-char
(16-bit) truncation over 2000 distinct seeded inputs — proving the risk
this ADR reasons about is measured, not asserted away.

## Alternatives considered

- **32 hex / 128 bits as the default** (the original draft): rejected
  after the verified reference output was published — 16 hex is the
  documented, reproducible reference behavior, and 64 bits' collision math
  is genuinely acceptable at Phase 1's scale.
- **A single global default with no per-rule override**: rejected —
  `CLAUDE.md`'s stance is that thresholds are configuration, not literals;
  `token_length` living in `transform_config.yaml` per rule keeps that
  true here too.

## Consequences

- `docs/adr` and `TRANSFORM_COVERAGE.md`-derived tests
  (`tests/unit/test_pseudonymise.py`) are the source of truth for the
  exact expected hex output given the fake key `b"test-key-not-a-secret"`
  — any future change to the canonicalisation or hashing logic that
  changes these outputs is a breaking change to that test suite, by
  design.
- `config/keys.py`'s `MIN_KEY_BYTES = 16` (128-bit floor) is a **separate**
  decision from the token length — the key itself must stay strong even
  though tokens are intentionally shorter than the key.
