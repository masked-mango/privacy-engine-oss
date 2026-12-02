# 0008 — transform_config.yaml: rule-id-keyed routing as a ladder, not a flat map

> **Superseded by [ADR 0016](0016-policy-package-restructure.md).** Phase 2 replaces
> `transforms/transform_config.py` and `transforms/resolver.py` with the `policy/`
> package, and `domains/<pack>/transform_config.yaml` is renamed to `policy.yaml` —
> exactly the eventual replacement this ADR pre-authorised below. The *ladder shape*
> this ADR establishes (`levels: list[TransformLevel]`, most precise to least
> precise) survives unchanged into `policy/schema.py`'s `PolicyRule`. One gap this
> ADR left unenforced is now closed: §0.4 of the Phase 2 plan (ADR 0016) adds a
> startup validator for the ladder ordering this ADR described in prose
> ("most precise to least precise") but never actually checked.

## Context

Phase 1 needs to resolve, for each classified field, which of the six
transforms applies and with what configuration. `Category` alone can't
disambiguate a `quasi_identifier` between `generalise_age` (a date of
birth), `generalise_structured_code` (a postal code), or
`generalise_numeric_band` (a generic quasi-numeric field) — and neither can
`Field.dtype`, since `date_of_birth` is stored as a plain string by
Phase 0's own golden-dataset design. The resolution key has to be the
taxonomy rule id.

A first draft routed each rule id to a single flat `{action, config}` pair
and hard-suppressed every categorical quasi-identifier (`gender`,
`occupation`, `department`) for lack of anywhere else to go. Reviewed as
too narrow: an engine meant to eventually cover many kinds of sensitive
data (IP addresses, geo coordinates, categorical attributes, timestamps),
not just the six Phase 1 transforms, needs a routing shape that doesn't
require a rewrite every time a new transform type is added.

## Decision

Each rule (and each category fallback) resolves to a **ladder** —
`levels: list[TransformLevel]`, most precise to least precise, ending in
suppression — instead of a single action. `resolve_action()`
(`transforms/resolver.py`) takes a `level_index` parameter, defaulting to
`0`, the only value Phase 1 ever passes. There is no escalation loop, no
k-anonymity-driven "try level 0, check group sizes, escalate to level 1"
logic in Phase 1 — that's explicitly deferred to Phase 3, once the
validation/gate layer that would drive such a decision exists. The ladder
shape costs nothing extra to implement today (every Phase 1 rule is a
one-level ladder) and means Phase 3 can add escalation over the same file
without a schema migration.

Two supporting decisions, both discovered empirically rather than assumed
up front:

- **`field_overrides`**: `salary_or_premium_regex` matches both `salary`
  (~25k–120k) and `premium` (~200–5000 in the golden dataset) — a single
  `breaks` list can't serve both. `field_overrides: dict[field_name,
  config_overrides]` shallow-merges onto the resolved level's config for a
  named output field.
- **Uniform runtime-config injection**: rather than a second dispatch table
  keyed on "which actions need `reference_date`", the orchestrator always
  injects `reference_date` and the loaded `identifiers` config into every
  transform's runtime config dict; unused keys are simply ignored by
  transforms that don't read them. One uniform rule instead of two lookup
  tables.

Deliberately **not** named `policy.yaml` and not a real policy DSL —
`PHASE_BRIEFS.md`'s Phase 2 brief describes Phase 2 as "replacement of
Phase 1's config map with policy-driven resolution." The *ladder shape* is
what's expected to survive into Phase 2/3; the flat rule-id-keyed routing
mechanics around it are understood to be temporary.

## Alternatives considered

- **Flat `{action, config}` per rule** (the original draft): rejected —
  no path to categorical/multi-level generalisation without a breaking
  schema change later.
- **A `frozenset` of "actions requiring reference_date"** consulted by the
  orchestrator as a second dispatch table: rejected in favor of uniform
  injection (above) — avoids a second lookup table that has to stay in
  sync with the registry.
- **Inline per-rule format specs for `generalise_structured_code`**:
  rejected — see `docs/adr/0011`.

## Consequences

- `category_fallback` must cover every `Category` except `PROHIBITED`
  (enforced by `TransformConfig`'s own validator) — `PROHIBITED` never
  reaches resolution because the orchestrator aborts on it immediately
  after classification.
- A domain pack author can declare more than one level per rule today
  (harmless — Phase 1 ignores anything past index 0), which is intentional
  headroom, not dead configuration.
