# 0014 — `Category.SPECIAL_CATEGORY`, the complete Art. 9 list, and `Justification`

## Context

`CLAUDE.md` §9 requires special-category data under UK/EU GDPR Art. 9 to default to
suppression, with anything else requiring "a lawful basis and ... written
justification, never a transform default." Phase 1 had no way to express this: no
`Category` value for it, and no mechanism to record and enforce that a written
justification exists before a non-suppress action is allowed. Phase 2's healthcare
pack has real Art. 9 candidates (`blood_type`, `diagnosis`, `medication`), making
this a concrete need rather than a hypothetical.

## Decision — `SPECIAL_CATEGORY` as one generic enum value, documented completely

`core/models.py`'s `Category` gains `SPECIAL_CATEGORY`. It stays a single generic
value — the engine does not attempt to model each Art. 9 sub-category separately —
but its docstring and any domain pack taxonomy comment referencing it must state the
full list, because a partial list invites an author to conclude a field is out of
scope when it is not:

1. racial or ethnic origin
2. political opinions
3. religious or philosophical beliefs
4. trade union membership
5. genetic data
6. biometric data, where processed for the purpose of uniquely identifying a person
7. data concerning health
8. data concerning sex life
9. data concerning sexual orientation

**Criminal-offence data is explicitly excluded.** The ICO is direct: "Personal data
about criminal allegations, proceedings or convictions is not special category
data" — it sits under Art. 10, a related but distinct regime. A domain pack
encountering such a field must classify it `sensitive_attribute` (or a future
dedicated category), never `special_category`. Mislabelling it would attach Art. 9
machinery (the justification requirement below) to a field whose actual legal
requirements are different, which is worse than having no machinery at all — it
would give a false sense of having handled the right regime.

Healthcare's `blood_type`/`diagnosis`/`medication` remain classified
`sensitive_attribute`, not `special_category`, in this phase — deliberately. They
are reclassified once a real pack wants to retain them under a written
justification (Justification, below, gives the mechanism); until then, reclassifying
them with no justification behind the reclassification would be a bare category
change with no capability backing it.

## Decision — `Justification`: two required fields, not one, strings not enums

```python
class Justification(BaseModel):
    model_config = ConfigDict(frozen=True)
    article_6_basis: str
    article_9_condition: str
    author: str
    recorded_on: dt.date
    note: str
```

All five fields are required; the four string fields reject blank/whitespace-only
after strip.

**Why two legal-basis fields, not one.** Art. 9 processing genuinely needs both,
independently — the ICO states plainly that a controller "must identify both a
lawful basis under Article 6 **and** a condition for processing special category
data under Article 9." A single generic "basis" field would let an operator record
half the requirement and still pass validation.

**Why strings, not enums.** The Art. 6 legal bases and Art. 9 conditions are UK/EU
specific. `CLAUDE.md` §2 makes locale and jurisdiction *inputs*, not constants — a
hardcoded UK vocabulary in `policy/schema.py` would be exactly the domain assumption
wearing a generic name that §2 warns against for the same reason a UK postcode
regex doesn't belong in `core/`. A controlled vocabulary, if wanted, belongs in a
future jurisdiction overlay — not built now, since nothing currently needs it.

**"Records a rationale, does not establish compliance."** Stated verbatim in the
model's docstring: the engine enforces that a justification exists and is
structurally complete (non-blank fields); it does not, and cannot, evaluate whether
the stated Art. 6 basis or Art. 9 condition is legally valid for the processing in
question. That assessment is the controller's responsibility. This distinction
matters because it is easy to read "justification required" as "compliance
verified," which this mechanism explicitly does not claim.

**Written verbatim into the run manifest**, for audit — see ADR 0016 for the
manifest shape change this drives. `Justification`'s own docstring warns it must
never contain personal data: an operator writing this field is documenting a policy
decision about a *category* of data, not describing an individual, and the manifest
is not a place for the latter.

**Noted, not scoped, as future work.** UK DPA 2018 Sch. 1 requires an Appropriate
Policy Document for many substantial-public-interest Art. 9 conditions. A future
`appropriate_policy_document` reference field on `Justification` is where that would
live; not built now, since no current pack's justification needs it.

## Decision — where `Justification` lives, and the reachability definition it governs

`category_fallback` values and `rules` values share one model, `PolicyRule`, so
`justification: Justification | None` is one field on `PolicyRule` — sitting at
**ladder level, a sibling of `levels`**, not attached to an individual
`TransformLevel`. This is deliberate: a future Phase 3 escalation walker moves
between levels of the same ladder, and a justification attached only to level 0
would silently stop covering the field the moment escalation moved past it. One
justification governs the whole ladder.

**A policy entry is *special-category-reachable* iff:**

- it is `category_fallback[SPECIAL_CATEGORY]`; or
- it is `rules[R]` where taxonomy rule `R` has `category == SPECIAL_CATEGORY`; or
- it is `rules[R]` where `R` participates in a `union_group` (ADR 0013) that has at
  least one `SPECIAL_CATEGORY` member.

The third clause exists because, without it, a rule that is *not itself*
special-category but is unioned with one that is could retain the field under a
non-suppress action with no justification recorded anywhere — the union means the
field genuinely carries the special-category classification too, even though the
winning rule's own declared category is something else.

**Deliberate asymmetry: generic category fallbacks other than `SPECIAL_CATEGORY`
are never reachable**, even when a union participant falls back to one.
`category_fallback[quasi_identifier]` serves every quasi-identifier field in the
pack; requiring an Art. 9 justification on it merely because one unioned field
happens to resolve there via fallback would over-apply the requirement to
categories with nothing to do with Art. 9. That interaction (a special-category
union member losing to a generic quasi-identifier fallback) is instead governed by
the rank tie-break rules and the justified-action-loses check — see ADR 0016.

**Justification is required iff** the entry is special-category-reachable *and* its
`levels[0]` action is not `suppress_column`. **Forbidden** (rejected at load,
naming the entry) otherwise — both on non-reachable entries (nothing to justify) and
on reachable entries whose action *is* `suppress_column` (an unnecessary
justification would land in the manifest implying a retention decision nobody
made). Checked at **level 0 only**, which ADR 0016 explains is sound given ladder
monotonicity.

## Alternatives considered

- **Per-Art.-9-subcategory enum values** (`RACIAL_ETHNIC_ORIGIN`,
  `GENETIC_DATA`, ...): rejected — no current pack needs to distinguish them, and a
  single generic value with a completely documented list captures the legal
  requirement without engine complexity nothing yet uses.
- **A single `legal_basis: str` field on `Justification`** instead of two: rejected
  — see "why two fields," above; it would let an operator satisfy only half the Art.
  9 requirement.
- **Enum-typed `article_6_basis`/`article_9_condition`**: rejected — see "why
  strings," above; would hardcode a UK/EU-specific vocabulary into `core`-adjacent
  code that `CLAUDE.md` §2 requires to be domain/jurisdiction-agnostic.
- **Justification per `TransformLevel`** instead of per ladder: rejected — would
  silently stop covering a field the moment a future escalation walker moves past
  level 0.

## Consequences

- Retaining any special-category field under a non-suppress action now requires a
  structurally complete, non-blank `Justification` in `policy.yaml`, checked at
  startup — an author cannot accidentally ship a retention decision with no
  documented rationale.
- The reachability definition, not just "is this rule's own category
  `special_category`," must be re-derived correctly by anyone extending
  `policy/validator.py`'s checks — the union clause is easy to miss and was itself
  a fix discovered mid-design (Phase 2 plan §0.5).
- No shipped pack (insurance, hr, healthcare) currently uses a non-suppress
  `special_category` action — all three suppress by default. `Justification` is
  exercised by unit and orchestrator tests with synthetic policies, not by a golden
  demo, until a real use case needs retention.
