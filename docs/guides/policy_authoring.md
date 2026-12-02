# Policy authoring guide: writing a domain pack

This guide is for someone onboarding a new domain (or extending an existing one) by
writing `taxonomy.yaml` and `policy.yaml` — not by touching engine code
(`CLAUDE.md` section 2: onboarding a domain must require zero changes under `core/`).

Every rule below has a real startup validator behind it (`policy/validator.py`'s
`validate_policy_against_taxonomy`, run once at process start, before any data is
read). The validator's job is to fail loudly with a specific, actionable message; this
guide's job is to make that message predictable rather than surprising, so you fix the
YAML on the first try instead of guessing.

All examples below are real, working excerpts from a shipped pack (`domains/
insurance/`) unless explicitly marked "illustrative" — copy-pasteable, not invented for
this document.

---

## 1. A domain pack's files

```
domains/<pack>/
  taxonomy.yaml        # field-name patterns -> Category (required)
  policy.yaml           # Category/rule -> transform + validation config (required)
  recognizers.yaml       # free-text structured-identifier patterns (optional)
  fixtures.yaml           # Faker synthetic-generation config (optional, Phase 7)
  fixtures/              # golden CSV + generator script, if this pack has one
```

`domains/_base/identifiers.yaml` is shared, cross-pack infrastructure (structured-code
format specs), not something a new pack usually needs to touch.

---

## 2. Taxonomy: classifying fields by name

```yaml
version: 1
domain: insurance
rules:
  - id: email_exact
    category: direct_identifier
    match_type: exact
    pattern: "email"
    case_sensitive: false
    description: "Email address"

  - id: mail_substring
    category: quasi_identifier
    match_type: substring
    pattern: "mail"
    case_sensitive: false
    description: >-
      Deliberately loose substring rule that also matches "email".
```

**`match_type` has a fixed precedence: `exact` beats `substring` beats `regex`.** The
second rule above is real, and deliberately never wins against a field literally named
`email` — `email_exact` (exact) always beats `mail_substring` (substring) for that
field, even though `mail_substring` also matches. This is how you can ship a loose
catch-all rule (`substring: "mail"`) without it accidentally overriding a precise one.

**Field names are matched case-insensitively by default** (`case_sensitive: false` is
the convention every shipped rule uses explicitly, even though it is the default —
write it anyway; a reader should not have to know the default to know what a rule
does).

**A field may match more than one rule, and may legitimately carry more than one
category** (`payment_history`-shaped fields are both a quasi-identifier and a
sensitive attribute in some packs). Classification returns a *set* of categories, and
policy resolution is most-restrictive-wins — you do not need one rule per field to
avoid this; write the rules that are true and let resolution do the rest.

**Two `exact` rules with the same normalised pattern are rejected outright** — an
unambiguous authoring mistake, not a precedence question, caught before any field is
even classified against the taxonomy.

---

## 3. Policy: a rule id gets a ladder

```yaml
rules:
  email_exact:
    levels:
      - action: pseudonymise
        config: { token_length: 16 }
  dob_exact:
    levels:
      - action: generalise_age
        config: { band_size: 5, max_plausible_age: 120 }
```

Every rule id from the taxonomy gets an entry here — a **ladder**: one or more
`{action, config}` levels, most packs today using exactly one. The ladder shape exists
for future escalation (Phase 3+) but is not required to have more than one level; every
shipped pack today uses one-level ladders throughout.

**Every `action` named anywhere — a rule level, or a `category_fallback` level — must
be a real, registered transform name** (`transforms/registry.py`). An unranked or
misspelled action is rejected even if it sits at a ladder level your data never
reaches — the validator checks every declared action, not just the ones a given run
would exercise.

**Ladders must be monotonic: each level must be at least as restrictive as the one
before it.** `[passthrough, suppress_column]` is fine; `[suppress_column,
passthrough]` is rejected, naming the offending rule id in the error
(`rule:<rule_id>`). A one-level ladder ending in `passthrough` is fine too — there is
no "must end in suppression" requirement.

---

## 4. `category_fallback`: the completeness requirement

```yaml
category_fallback:
  direct_identifier:   { levels: [{ action: suppress_column }] }
  quasi_identifier:    { levels: [{ action: suppress_column }] }
  sensitive_attribute: { levels: [{ action: suppress_column }] }
  free_text:            { levels: [{ action: suppress_column }] }
  special_category:      { levels: [{ action: suppress_column }] }
  non_sensitive:          { levels: [{ action: passthrough }] }
  unclassified:            { levels: [{ action: suppress_column }] }
```

**Every `Category` except `prohibited` must have an entry here — no exceptions, no
"I'll add it later."** `prohibited` is deliberately excluded: a prohibited field (a
card CVV under PCI-DSS) is never routed through a fallback at all — the orchestrator
aborts the run the moment one is classified, before any transform resolution.

**`unclassified` must resolve to `suppress_column` specifically — no other action is
accepted.** This is the fail-closed backstop: a field the taxonomy has no opinion
about at all gets the single safest possible treatment, not whatever
`category_fallback.unclassified` happens to say. The validator error names
`unclassified` directly if you try anything else.

---

## 5. `union_group`: when several rules describe the same underlying field

Illustrative — no shipped pack uses this yet, but the mechanism is real and tested.

```yaml
# taxonomy.yaml
rules:
  - id: patient_condition
    category: special_category
    union_group: patient_risk
  - id: patient_condition_qi
    category: quasi_identifier
    union_group: patient_risk
```

A `union_group` says "these rules, when they fire together on the same field, must
agree." Two things are checked:

- **Tie-freedom.** At the *rank* (ladder position) the most-restrictive-wins
  resolution actually uses, every group member's chosen action must agree — both on
  the action name *and* its config. Two members disagreeing at the winning rank is
  rejected naming the group and the rank (`union_group 'g' rank 1`); a full-group tie
  that resolves cleanly at rank 0 does not save a real disagreement buried at rank 1 —
  the validator checks every rank a member could win at, not just the overall winner.
- **Justified-action-loses.** If one group member carries a `Justification` (below)
  and its action does **not** win resolution, that is rejected — a justification that
  is quietly overridden by an unjustified rule elsewhere in the same group means the
  Article 9 decision you recorded was never actually applied.

---

## 6. `Justification`: required exactly where it matters, forbidden everywhere else

```yaml
rules:
  cond:
    levels:
      - action: generalise_date
        config: { granularity: year }
    justification:
      article_6_basis: "Art. 6(1)(f) legitimate interests"
      article_9_condition: "Art. 9(2)(h) health or social care management"
      author: "i.ema"
      recorded_on: 2026-08-10
      note: "Agreed with the DPO."
```

**Required** whenever a rule is "special-category-reachable" (its own `category` is
`special_category`, or it participates in a `union_group` with a member that is) *and*
its resolved action is anything other than `suppress_column`. Retaining
special-category data in any form is an Article 9 decision, and the engine will not
let you make it silently.

**Forbidden** in two cases, both checked: on a rule resolving to `suppress_column`
(there is nothing to justify — you removed the data, not retained it, so "never needs
one" is the exact rejection reason), and on a rule that is not special-category-
reachable at all (`not special-category-reachable` — a `Justification` on an ordinary
`direct_identifier` rule is rejected, not silently accepted as harmless extra
metadata).

---

## 7. `validation`: weights, thresholds, and the checks registry

```yaml
validation:
  k: 5                          # optional; falls back to suppress_rare.k
  l: 2                          # optional; l_diversity's own threshold, no fallback
  population_size: 4200000      # optional; enables journalist_risk
  checks:
    k_anonymity:      { enabled: true,  weight: 0.4 }
    uniqueness:       { enabled: true,  weight: 0.3 }
    prosecutor_risk:  { enabled: true,  weight: 0.2 }
    marketer_risk:    { enabled: true,  weight: 0.1 }
    journalist_risk:  { enabled: false }
  thresholds:
    medium: 0.25
    high: 0.50
    critical: 0.75
```

- Every `checks` key must be a name the engine actually registers (`k_anonymity`,
  `uniqueness`, `prosecutor_risk`, `marketer_risk`, `journalist_risk`, `l_diversity`)
  — an unrecognised name is rejected, naming it directly.
- An `enabled: true` check **must** carry a `weight`; a `disabled` check must not (or
  may simply omit it) — a weight on a disabled check is legal but pointless, never an
  error.
- **Every enabled check's weights must sum to exactly 1.0**, within ordinary
  floating-point tolerance (this is the one deliberate use of tolerance in the whole
  config-comparison story — everywhere else, equality is exact). All checks disabled
  sums to `0.0`, which is rejected the same way — a policy that measures nothing is
  not a valid policy.
- **`thresholds` must be strictly increasing and each value in `[0, 1]`** — `medium <
  high < critical`, no two equal, none out of range.
- `k` (falls back from `suppress_rare.k` if unset there and declared here, or vice
  versa) and `population_size`, if declared, must be positive. `l` — l-diversity's own
  threshold — has **no** fallback source (unlike `k`); declare it directly under
  `validation.l` or `l_diversity` reports `COULD_NOT_RUN`.

### The gap between "enforced" and "measured" — a worked example that gets your run blocked

`suppress_rare.quasi_id_rules` controls **enforcement**: which quasi-identifier
columns `suppress_rare` actually groups on and drops rare combinations for. The
validation checks measure something wider and more honest: **every column the
taxonomy classifies as a quasi-identifier that is still present in the released
output**, regardless of what `suppress_rare` was told to group on.

`domains/healthcare/policy.yaml` demonstrates this deliberately. Its taxonomy
classifies five fields `quasi_identifier` (`dob_exact`, `gender_exact`,
`last_visit_exact`, `latitude_exact`, `longitude_exact`); `gender`/`latitude`/
`longitude` are suppressed entirely by policy, but `dob_exact` (generalised to an age
band) and `last_visit_exact` (generalised to month) both survive into the output.
`suppress_rare.quasi_id_rules` names only `[dob_exact]`. The validation checks
correctly measure risk across **both** surviving quasi-identifier columns — and that
wider, honest measurement is what determines the gate decision, not the narrower
grouping `suppress_rare` enforced against. The golden healthcare run is **blocked** by
this, on purpose: it is the demonstration that a narrow `quasi_id_rules` list does not
make the engine blind to the columns it left out.

If your run gets blocked and you expected an APPROVE, check this first: does
`suppress_rare.quasi_id_rules` name every quasi-identifier column that actually
survives into your output? If not, either widen it, or accept that the composite score
is measuring a real surface `suppress_rare` isn't protecting.

---

## 8. `recognizers.yaml` and `min_redaction_recall`: free-text release

```yaml
# recognizers.yaml
version: 1
domain: insurance
recognizers:
  - entity: POLICY_NUMBER
    patterns:
      - name: policy_number_format
        regex: '\bPOL-[0-9]{6}\b'
        score: 0.9
    context: [policy, "policy number", policyholder]
```

```yaml
# policy.yaml
rules:
  notes_free_text_substring:
    levels:
      - action: redact_free_text
        config: { threshold: 0.4 }
validation:
  min_redaction_recall: 0.85
  min_redaction_recall_per_entity:
    PERSON: 0.9
    EMAIL_ADDRESS: 0.9
```

Any rule routed to `redact_free_text` requires a matching, real, committed benchmark
entry in `tests/fixtures/redaction_benchmarks.json` — keyed on `(model_name,
model_version, threshold, recognizer_set_hash)`, where `recognizer_set_hash` is
computed from *this pack's own* `recognizers.yaml` (or `None`, hashed consistently, if
the pack has none). No matching entry at all is rejected outright
("no benchmark entry"); the threshold config key missing or non-numeric is rejected
before that lookup even runs.

`min_redaction_recall`/`min_redaction_recall_per_entity` are optional floors compared
against that benchmark entry's measured recall — a benchmark existing is sufficient
when no floor is declared. An **unmeasured** recall (`None` in the benchmark, or an
entity type the benchmark never reported at all) is treated as **below any declared
floor** — never silently skipped.

`model_name`/`model_version` default to the transform's own pinned constants
(`transforms/redact.py`'s `DEFAULT_MODEL_NAME`/`DEFAULT_MODEL_VERSION`) when omitted
from the rule's config — the benchmark lookup uses the same defaults, so a
threshold-only config and the transform's actual runtime configuration never
silently diverge.

---

## 9. Troubleshooting by error message

Every rejection is a `PolicyError` naming what's wrong. If the startup validator
rejects your pack, the message tells you which section above to revisit:

| Error mentions... | Look at |
|---|---|
| a category name (e.g. `special_category`) and "fallback" | §4 — `category_fallback` completeness |
| `unclassified` | §4 — must be `suppress_column`, nothing else |
| an action name you didn't expect | §3 — misspelled or unregistered action |
| `rule:<id>` | §3 — a non-monotonic ladder |
| `union_group '<name>' rank N` | §5 — a real disagreement at a rank the group could win at |
| "disagreeing actions" / "different config" | §5 — union members must fully agree at the winning rank |
| "requires a justification" | §6 — a special-category-reachable rule needs one |
| "never needs one" | §6 — a `suppress_column` rule has a `Justification` it shouldn't |
| "not special-category-reachable" | §6 — a `Justification` on a rule that doesn't need one |
| a check name and "weight" | §7 — an enabled check with no weight |
| "sum to 1.0" | §7 — enabled weights don't add up |
| "strictly increasing" / `[0, 1]` | §7 — `thresholds` shape |
| `population_size` / `validation.l` | §7 — must be positive if declared |
| "no recognizer_set_hash/redaction_benchmarks" | §8 — `redact_free_text` used with no benchmarks supplied at all |
| "no benchmark entry" | §8 — no matching `(model, version, threshold, hash)` row |
| "unmeasured" | §8 — a declared floor against a `None` recall value |
| `subject_id_field` | not covered above — `reversible_encrypt` (Phase 5) requires `policy.subject_id_field` to be set |

Every one of these is checked **once, at startup, before any data is read** — a
misconfigured pack fails the same way whether your input file has one row or one
million.
