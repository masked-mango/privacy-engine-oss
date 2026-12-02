# 0009 — `suppress_rare`: both `drop` and `mask`, `drop` default; a distinct orchestrator stage

> **Partially superseded by [ADR 0017](0017-suppression-report-reshape-counts-not-values.md).**
> This ADR's claim that `SuppressionReport`'s field names "match
> `TRANSFORM_COVERAGE.md`'s manifest example exactly" no longer holds for
> `violations`/`QuasiGroupViolation`, which ADR 0017 deletes and replaces with
> `violation_size_histogram`/`smallest_violating_group_size` — a group's actual
> quasi-identifier value combination turned out to be a leakage risk in its own right
> once Phase 3 made that field's implications precise. Every other decision below
> (both strategies implemented, `drop` default, `suppress_rare` as a distinct
> non-`Transform` orchestrator stage, data-type-agnostic design) is unaffected and
> remains current.

## Context

`suppress_rare` needed a decision on what happens to rows whose
quasi-identifier combination is rarer than `k`: null just the
quasi-identifiers (keep the row, keep its other data usable) or drop the
row entirely.

This was decided **twice**. First, asked directly: the user chose "null
the quasi-identifiers, don't drop the record" — reasoning that dropping
loses non-quasi data (e.g. a sensitive attribute) that could remain safely
analysable. That became the Phase 1 default of an explicit `strategy`
parameter (not hardcoded behavior), specifically so this wouldn't require
a rewrite if the decision changed.

It did change. `TRANSFORM_COVERAGE.md`, published after that first
decision, includes a **verified worked example** of `suppress_rare`
showing `rows_in: 9, rows_out: 7, rows_suppressed: 2` — rows in violating
groups are removed entirely, not retained with nulled quasi-identifiers.
That directly contradicts the first decision. Asked again, explicitly,
with the conflict stated plainly: the user chose **`drop`**, matching the
newer reference document, superseding the earlier choice.

## Decision

Both `"drop"` (default) and `"mask"` are implemented — the `strategy`
parameter already existed to make this a config choice rather than a
rewrite, so keeping both costs little extra and preserves the flexibility
the first decision was made for. `SuppressionReport`'s field names
(`k`, `quasi_ids`, `groups_total`, `groups_suppressed`, `rows_in`,
`rows_out`, `rows_suppressed`, `violations`) match `TRANSFORM_COVERAGE.md`'s
manifest example exactly.

`suppress_rare` is a **distinct final orchestrator stage**, not routed
through the `Transform` protocol / registry:

- Its actual contract returns `(frame, SuppressionReport)` — the
  `Transform` protocol's `apply() -> pl.LazyFrame` return type can't
  express a report alongside the frame.
- It must see every row's quasi-identifier **combination** at once
  (a group-by), which doesn't fit the per-column, one-field-at-a-time
  shape every other transform adapter uses.
- It runs **after** every per-column transform, on already-generalised
  values (banded ages, truncated postcodes) — k-anonymity suppression
  naturally operates on the generalised representation, not raw values.

It is also **data-type-agnostic by construction**: it never inspects what
*kind* of quasi-identifier a column holds, only its current values and
group sizes. Whatever generalisation produced those values — age banding,
postcode truncation, a future geo-grid or IP-prefix transform — is opaque
to it. This is deliberate: the privacy-escalation *policy* (drop, mask,
and later "generalise further" or "bucket") stays a single, reusable
function, independent of what transform produced the values it's grouping.

## Alternatives considered

- **Only `mask`, matching the first decision, treating
  `TRANSFORM_COVERAGE.md`'s example as imprecise**: rejected — the
  document explicitly states its examples are "real output... nothing here
  is illustrative-only," so it was treated as authoritative and the
  question was re-asked rather than silently overridden either direction.
- **Only `drop`, discarding the `mask` implementation**: rejected — `mask`
  was already fully implemented and tested from the first round; keeping
  it costs nothing and preserves a real, previously-requested capability.
- **Routing `suppress_rare` through the `Transform` protocol** with a
  workaround return shape: rejected — see the contract mismatch above; a
  distinct orchestrator stage is a cleaner fit than distorting the
  protocol.

## Consequences

- `docs/adr/0008`'s ladder concept and `suppress_rare`'s `strategy` are
  two independent extension points: a future "generalise" strategy value
  (escalate to the next ladder rung) would need `suppress_rare` to accept
  a callback or the resolver itself, not just a literal string — flagged
  as future work, not built now.
- **Idempotency differs by strategy**: `drop` is straightforwardly
  idempotent (re-running on already-suppressed output changes nothing
  further, since every surviving group already satisfies `k`). `mask`'s
  *frame* is idempotent (nulling an already-null cell is a no-op) but its
  *report* is not — a second pass may still list an already-nulled
  all-null group as a "violation," since the function only inspects
  current values, not history. Documented so this isn't mistaken for a bug
  in testing.
