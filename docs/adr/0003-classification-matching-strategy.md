# 0003 — Taxonomy matching: precedence tiers and where ambiguity is resolved

## Context

A taxonomy can contain multiple rules of different `match_type`s (`exact`,
`substring`, `regex`) that all match the same field name, sometimes with
different `category` values. The engine must resolve this deterministically
and fail closed when it genuinely cannot.

The first draft of this design proposed a static, all-pairs check at
taxonomy-load time: compare every rule against every other rule and reject
the taxonomy if any pair could conflict. That works for `exact` vs. `exact`
(two literal strings are trivially comparable) but breaks down for
`regex` vs. `regex` or `regex` vs. `substring`: whether two arbitrary regular
expressions can ever match the same string is not, in general, decidable by a
simple pairwise algorithm, and attempting it would either produce false
positives (rejecting taxonomies that never actually conflict on real data) or
silently miss real conflicts (patterns that *can* overlap but whose overlap
the algorithm fails to detect).

## Decision

Split the check by what can actually be verified safely:

- **At taxonomy load time** (`classify/taxonomy.py`, `Taxonomy` model
  validators): only checks that don't require regex-overlap reasoning —
  reject duplicate rule ids, reject structurally invalid rules (bad
  `match_type`, `category: unclassified`, an unparseable regex pattern), and
  reject **obvious `exact`-vs-`exact` conflicts** (two `exact` rules with the
  same normalized literal pattern but different categories) — a plain
  string-equality check, safe to do generically.
- **At classification time** (`classify/matcher.py::find_best_match`,
  called from `classify/classifier.py`), evaluated against the actual field
  being classified: find every rule that matches the field's real name, group
  matches by precedence tier (`exact` > `regex` > `substring`), and if the
  *highest* tier with any match contains multiple rules that disagree on
  category, raise (`AmbiguousMatchError` in `matcher.py`, translated to
  `TaxonomyError` in `classifier.py`) — grounded in one real field, not a
  hypothetical worst case over the whole rule space. If the highest tier's
  rules agree on category (a harmless duplicate), the first-declared rule
  wins, deterministically.

Precedence itself — `exact` beats `regex` beats `substring` — reflects
taxonomy-author intent: an exact match is unambiguous, `substring` is the
loosest and most accident-prone (a `"notes"` substring rule would also match
a hypothetical `"footnotes_id"` direct-identifier field), so a tighter rule
must be able to override a looser one for the same field even when they
disagree on category.

## Alternatives considered

- **Static all-pairs regex-overlap analysis at load time** (the original
  draft): rejected for the reasons above — not generally decidable, and the
  wrong place to spend engineering effort for Phase 0.
- **No load-time checks at all, defer everything to classify time**:
  rejected — an obvious exact/exact conflict is a plain, cheap, generically
  safe check and catching it at load time (before any data is read) gives a
  faster, clearer failure than waiting for a specific field to trigger it.
- **Resolve ambiguity silently by declaration order, never raise**: rejected
  — this is precisely the "guess which of two conflicting sensitivity
  judgments is correct" behavior CLAUDE.md rule 5 prohibits. An ambiguous
  taxonomy for a real field is a taxonomy authoring bug and must abort the
  run, not silently produce a plausible-looking classification.

## Consequences

- `classify/matcher.py` stays a pure, easily property-tested module with no
  knowledge of taxonomy file paths or the engine's error hierarchy —
  `AmbiguousMatchError` is a plain `Exception`, translated to the typed
  `TaxonomyError` one layer up, in `classifier.py`, which does have that
  context.
- A regex/regex conflict that never actually occurs against real data (two
  patterns that theoretically could overlap, but the dataset being
  classified never has a field name they both match) is never flagged — this
  is intentional: catching it only when it's real avoids both false
  positives and the undecidability problem, at the cost of not being able to
  prove a taxonomy conflict-free in the abstract, only against the data it is
  actually run over.
- `tests/unit/test_matcher.py::
  test_same_tier_different_category_raises_ambiguous_match_error` and
  `tests/unit/test_classifier.py::
  test_same_tier_conflict_on_a_real_field_raises_taxonomy_error` exercise
  exactly the motivating example (`^customer_.*$` vs. `.*email.*` both
  matching a field named `customer_email`) to keep this decision from
  regressing.
