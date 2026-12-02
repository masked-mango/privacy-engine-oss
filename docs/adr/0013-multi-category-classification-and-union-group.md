# 0013 — Multi-category classification: `list[Category]`, and `union_group` for same-tier disagreement

## Context

ADR 0012 deferred multi-category classification to Phase 2, on the grounds that
neither shipped Phase 1 pack had a field needing it. Phase 2's healthcare pack does:
a field can legitimately match more than one taxonomy rule with different
categories (the worked example is a `condition`-style field that is both a
`special_category` health field and a `quasi_identifier` in its own right).
`CLAUDE.md` §9 anticipated this directly — "the classifier returns a **set**, and
resolution is **most-restrictive-wins**" — and named `date_of_birth` (quasi-identifier,
and in some jurisdictions closer to a direct identifier) as the canonical example.

Two design questions had to be answered before `Classification` could grow this
capability: what container type, and under what conditions does a field's multiple
tier-matches actually count as multiple true classifications rather than as noise
from a looser, lower-confidence match.

## Decision — `list[Category]`, not `set`

`CLAUDE.md` §9 says "a set." A `set` has no stable iteration order, and `CLAUDE.md`
§4 forbids depending on unstable iteration order for anything that reaches output —
including `resolved_by` provenance strings and the manifest's `categories` field,
both of which are written verbatim to disk. `Classification.categories` is
implemented as `list[Category]`, non-empty, with elements in declaration order — see
"index alignment" below. This is a deliberate divergence from `CLAUDE.md`'s literal
wording, made explicit here rather than silently.

`Classification.matched_rules` and `matched_patterns` are index-aligned with
`categories`: `categories[i]` is the category of the rule at `matched_rules[i]`. This
alignment is load-bearing — `policy/resolver.py` builds one candidate per matched
rule by zipping the three lists together (§1.3 of the Phase 2 plan), so an
independent sort or dedup of `categories` alone would silently break which category
belongs to which rule. The one exception is the synthesized unclassified case:
`categories=[Category.UNCLASSIFIED]` with empty `matched_rules`/`matched_patterns`.

An earlier draft of `Classification`'s validator sorted and deduplicated
`categories` independently, which passed every test written against a single
category but would have silently corrupted the pairing the moment a real
multi-category field was classified — caught by re-reading `policy/resolver.py`'s
own pseudocode against the model rather than by a failing test. Fixed by replacing
the sort/dedup validator with a length-alignment check.

## Decision — union happens only within the same tier, and only when marked

Tier precedence (exact > regex > substring) already exists in Phase 0/1's
`classify/matcher.py` and is unchanged: it fully excludes lower tiers when a higher
tier matches. A looser rule matching **in addition to** an exact match is evidence of
a weaker signal, not an additional true classification, so tier precedence continues
to apply before union is even considered.

Within the single best tier, if more than one rule matches the same field name with
**different** categories, that is ambiguous by default (`AmbiguousMatchError`,
unchanged Phase 0/1 behavior) — **unless** every disagreeing rule shares a
`TaxonomyRule.union_group: str | None` marker, in which case all of their categories
are unioned onto the field instead of raising. Unmarked same-tier disagreement stays
an error; `union_group` is strictly opt-in.

**Known divergence from `date_of_birth` being naturally cross-tier.** `CLAUDE.md`
§9's own worked example — DOB as quasi-identifier and, in some jurisdictions, closer
to a direct identifier — is not something the matcher unions automatically, because
the two readings would typically arise from rules at different tiers (an exact
`date_of_birth` rule versus a looser pattern), and tier precedence excludes the
loser before union logic ever runs. To express this intentionally, a taxonomy author
declares **both** rules at the **same** tier and gives them a shared `union_group` —
union is a same-tier mechanism by construction, and a cross-tier union attempt is
rejected at load (below), not silently reinterpreted as same-tier.

## `union_group` validity — three checks, all `TaxonomyError` at load

A `union_group` value is valid only if, across every rule declaring it:

1. **≥2 participants.** A group with one member unions nothing — almost always a
   typo in what should have been a shared group name on a second rule.
2. **≥2 distinct categories.** A group whose members all carry the same category
   changes no runtime behavior (they'd resolve to one category with or without the
   marker) while telling every future reader that something multi-category is
   happening here. It also bypasses the pre-existing same-category-duplicate
   collapse path, which is where that case already belongs. Rejected, naming the
   group and the single category it spans.
3. **Exactly one `match_type` tier represented.** A cross-tier group cannot do what
   its author intends (tier precedence would exclude the lower-tier members before
   union ever applies) and must say so at load rather than silently under-delivering
   at classify time.

## Alternatives considered

- **`set[Category]`, following `CLAUDE.md` §9 literally**: rejected — unstable
  iteration order is directly forbidden from reaching output by `CLAUDE.md` §4, and
  `resolved_by`/manifest provenance strings need a defined order.
- **Union any same-tier disagreement automatically, no marker**: rejected — most
  same-tier disagreement is a genuine taxonomy authoring conflict (two rules that
  should not both match), and auto-unioning would mask that class of bug instead of
  raising `AmbiguousMatchError` as before. Requiring an explicit, named,
  validated `union_group` keeps the default fail-closed and makes deliberate
  multi-category fields self-documenting in the YAML.
- **Cross-tier union**: rejected — see the `date_of_birth` divergence above; it
  would require abandoning tier precedence's semantics for exactly the fields that
  most need it (a strong signal should not be diluted by a weak one).

## Consequences

- A field carrying more than one category must be handled by every downstream
  consumer of `Classification` as a list, in declaration order — `policy/
  resolver.py`'s per-rule candidate building, `cli.py`'s report formatting (every
  matched rule/category shown, not just the first), and `manifest.py`'s
  `ColumnOutcome.categories`/`matched_rules` all read the full lists.
- A domain pack author who wants a field to carry two categories must declare two
  same-tier rules with a shared `union_group` — there is no way to express this with
  a single rule, by design (one rule, one category, keeps the taxonomy's per-rule
  meaning simple).
- `find_best_match` (the old, single-result Phase 0/1 matcher function) is deleted;
  `find_best_matches` (list-returning) is the only matcher entry point going
  forward.
