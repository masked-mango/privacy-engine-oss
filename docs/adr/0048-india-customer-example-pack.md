# 0048 — An example pack for Indian customer data

## Context

The project is positioned for teams handling Indian personal data but shipped no
example for Indian identifiers.

## Decision

Add `domains/india_customer` as configuration only.

- **Aadhaar is suppressed, not tokenised.** Removal is the conservative default;
  a pack author who needs to link on it can change one rule.
- **PAN, mobile, name and customer ID are tokenised**, matching other packs.
- **Fabricated identifiers use shapes that cannot belong to anyone** (Aadhaar
  starting `1`, PAN holder letter `X`, mobile starting `5`).
- **No free-text recognisers yet**, so free text falls back to removal.
  (Recognisers were added later; redaction stays off. See ADR 0049.)
- **Not copied into the Docker image**, which would add a required key to every
  deployment's readiness check.

The choices are examples and have not had legal review.

## Engine change this exposed

`generalise_structured_code` raised on all-digit codes, which readers infer as
integers. It now converts integer columns to text explicitly. A code that lost a
leading zero fails its format pattern and is quarantined.

## Consequences

Test data with these shapes would be rejected by a validator that enforces real
identifier rules, so such validation must use separately designed fixtures.
