# 0012 — `Category.PROHIBITED` fails loudly; multi-category fields deferred and documented

> **The multi-category deferral is superseded by
> [ADR 0013](0013-multi-category-classification-and-union-group.md).** Phase 2
> builds what this ADR deferred: `Classification.category: Category` becomes
> `categories: list[Category]`, with `union_group`-marked same-tier disagreement as
> the mechanism for a field to carry more than one. The `Category.PROHIBITED`
> decision below is unaffected and remains current — prohibited fields still fail
> ingestion loudly, unchanged by Phase 2.

## Context

The updated `CLAUDE.md` added two new requirements around field shapes
Phase 1 must handle carefully:

1. A field that must never be stored at all (the PCI-DSS card CVV example)
   needs to fail **ingestion**, loudly — not be handled as a transform
   default.
2. A field can genuinely belong to more than one category (`payment_
   history` as both `sensitive_attribute` and `quasi_identifier`), needing
   "most-restrictive-wins" resolution. The current taxonomy (`Classification.
   category: Category`, one value) has no way to express this.

`TRANSFORM_COVERAGE.md` frames both under "what Phase 1 cannot handle — do
not pretend otherwise," alongside nested/composite values, one-to-many
relations, and sequences. The two items differ in urgency: `CLAUDE.md`'s
main body states the prohibited-category requirement in firm, present-tense
language ("The taxonomy carries a `prohibited` category and ingestion
fails loudly when one appears"); the multi-category item is phrased as a
future need ("it needs to allow several"), not a Phase 1 mandate.

## Decision — `Category.PROHIBITED`: built now

`core/models.py`'s `Category` enum gains `PROHIBITED`, alongside the
existing six values. `orchestrator.py` checks for it immediately after
classification (`step 3`, before `source.read()` and before any transform
resolution): any `PROHIBITED`-classified field raises
`ProhibitedFieldError` (a new `SystemicError` subclass) and aborts the run
with zero output. This is not a per-field quarantine — a prohibited field
reaching the transform layer means something upstream (source selection,
taxonomy authoring) is already broken, and hashing or banding it would
hide that bug behind a plausible-looking output rather than surfacing it.

`TransformConfig.category_fallback`'s "must cover every category"
validator excludes `PROHIBITED` — a prohibited classification never
reaches action resolution, so it never needs a resolvable fallback action.

Neither current domain pack declares a `prohibited` rule (no CVV-shaped
field in either golden dataset); this is infrastructure for a future
domain pack, exercised by a dedicated unit test (a synthetic taxonomy with
a `prohibited` rule, asserting the orchestrator aborts before reading
data) rather than by the golden demo.

## Decision — multi-category fields: deferred and documented, not built

Reworking `Classification.category: Category` into a set (or a small
ordered collection) with most-restrictive-wins resolution logic touches
already-shipped, tested Phase 0 code (`core/models.py`, `classify/
taxonomy.py`, `classify/classifier.py`, `classify/matcher.py`). Neither
current domain pack has a field that actually needs this — no rule in
`domains/insurance/taxonomy.yaml` or `domains/hr/taxonomy.yaml` matches
more than one category for the same field. Retrofitting this under Phase 1
schedule pressure, for a capability neither pack exercises, was judged
worse than deferring it deliberately — likely to Phase 2, alongside the
real policy engine, which will need the same most-restrictive-wins
resolution logic for its own purposes (a policy already has to reconcile
multiple applicable rules).

This decision follows `TRANSFORM_COVERAGE.md`'s own framing: it is listed
under "what Phase 1 cannot handle," which describes a known, accepted
limitation, not an oversight.

## A related, smaller decision: `FieldDType.UNKNOWN` gets a real guard

`CLAUDE.md`'s field-shapes-not-supported list also names nested/composite
values ("the engine currently has no answer and would stringify them").
Unlike multi-category, this gets one concrete defensive guard now:
`orchestrator.py`, before resolving an action for any field, checks
`field.dtype == FieldDType.UNKNOWN` and forces `suppress_column`
regardless of what the taxonomy/transform_config would otherwise resolve.
This is cheap (a few lines, already covered by
`tests/unit/test_orchestrator.py::test_unknown_dtype_forced_to_suppress_
column`) and directly prevents the exact silent-stringification failure
mode `CLAUDE.md` warns about, unlike multi-category support which would be
substantial new surface area for a capability nothing currently needs.

One-to-many relations and sequences get no code at all — both current
golden datasets are flat, one-row-per-subject, and detecting either shape
robustly is a real, separate design problem, not a guard-clause-sized fix.

## Alternatives considered

- **Build multi-category support now, in Phase 1**: rejected — see above;
  no current need, and the size of the change (a Phase-0 model rework)
  doesn't match the size of the actual requirement at this point.
- **`prohibited` as a quarantine (`ValueLevelError`) rather than a
  systemic abort**: rejected — `CLAUDE.md`'s language ("fails at
  ingestion, loudly") and the nature of the problem (a data-handling
  policy violation, not a malformed value) both point to systemic, not
  per-value.

## Consequences

- Adding a `prohibited` rule to a future domain pack's taxonomy is enough
  to get fail-loud behavior — no orchestrator or transform_config change
  needed.
- The multi-category gap is a known, load-bearing limitation of Phase 1's
  classifier: a taxonomy author cannot currently express "this field is
  both X and Y." Anyone extending a domain pack should know this before
  assuming the taxonomy can express arbitrary real-world category overlap.
