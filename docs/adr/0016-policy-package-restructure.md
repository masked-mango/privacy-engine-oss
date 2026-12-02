# 0016 — `policy/` package: rank table, canonical config equality, ladder monotonicity, and the v2 manifest

## Context

ADR 0008 built `transforms/transform_config.py` + `transforms/resolver.py` as
Phase 1's deliberately temporary rule-id-keyed routing mechanism, explicitly
flagged as something Phase 2 would replace with real policy-driven resolution.
Phase 2 does that: a new top-level `policy/` package (`schema.py`, `loader.py`,
`resolver.py`, `validator.py`, `_canonical.py`) replaces the old module pair, gains
multi-category-aware resolution (ADR 0013), `Justification` enforcement (ADR 0014),
and `output_allowlist` (ADR 0015), and adds the codebase's first cross-file startup
validation (`validate_policy_against_taxonomy`). This ADR covers the mechanics of
that restructure that don't belong in the three narrower ADRs above: the rank
table, config equality, ladder monotonicity, per-check validation scope, and what
breaks for anything holding a Phase 1-shaped manifest.

## Decision — the rank table is engine logic, not domain data

```python
_ACTION_RANK: dict[str, int] = {
    "suppress_column": 0,             # most restrictive
    "pseudonymise": 1,
    "generalise_age": 1,
    "generalise_numeric_band": 1,
    "generalise_structured_code": 1,
    "generalise_date": 1,
    "passthrough": 2,                 # least restrictive
}
```

Lives in `policy/resolver.py`, ranking the transform *registry's* action names —
never a `Category` — so it stays engine logic under `CLAUDE.md` §2's domain-agnosticism
rule, not something a domain pack could redefine. **No default rank.** An action
absent from this table is a configuration bug that must surface loudly: either at
startup, via `policy/validator.py`'s rank-totality check (walks every level of every
declared ladder, not just level 0 — a Phase 3 escalation into an unranked action
must not first fail on real data at escalation time), or, as a last defensive line,
at `resolve_action()` itself if a check is ever bypassed. `tests/unit/
test_policy_resolver.py::test_rank_table_covers_every_action_in_the_registry`
additionally asserts `_ACTION_RANK`'s keys equal `transforms/registry.REGISTRY`'s
keys directly — a future transform registered but never added to the rank table is
caught at the source, not only via a real policy happening to exercise it.

Multi-category resolution walks every candidate ladder a field's matched rules (or,
for an unclassified field, its single fallback) produce, ranks each candidate's
level-0 action, and the lowest rank wins — the most protective outcome. A tie at the
minimum rank is not silently broken by list order: same rank + different action
raises, naming both candidates; same rank + same action + different config raises
(config equality below); same rank + same action + equal config resolves
deterministically, by the alphabetically first `resolved_by` provenance string
(`"rule:<id>"` / `"category_fallback:<category>"`) — a documented, tested tie-break,
not an accident of iteration order (`CLAUDE.md` §4).

## Decision — canonical config equality, and deliberately no float tolerance

Two questions have to be answered together for the same-action/different-config
tie check: *which* config, and *what counts as equal*.

**Which config: the fully resolved one**, after `field_overrides[field_name]` has
been shallow-merged onto the level's config — the same merge Phase 1's resolver
already did. Comparing raw, pre-merge configs would report a false difference
between two candidates that resolve identically for the specific field being
classified, and would miss a real difference introduced by an override. This merged
config is also what the manifest ultimately records, so equality is defined over
exactly the thing that gets audited.

**What counts as equal: canonical string form**, via `policy/_canonical.py`'s
`canonical_config(config: dict[str, object]) -> str`:

- `dict` → key-sorted (YAML key order is not meaningful).
- `list` → element order **preserved** (`breaks: [0, 10, 20]` is not `[20, 10,
  0]` — order is meaningful here).
- Every scalar is emitted with an explicit **type tag**, not just its bare value.
- Permitted scalar types: `str`, `int`, `float`, `bool`, `NoneType`,
  `datetime.date`, `datetime.datetime` (checked before `date`, since `datetime` is a
  `date` subclass). Anything else raises `PolicyError` at the point of comparison —
  a config value the engine cannot canonicalise is one it cannot audit either.

Three consequences follow, each deliberate:

- **`bool` is tagged distinctly from `int`.** `isinstance(True, int)` is `True` in
  Python and `True == 1`; a naive comparison would treat `{"strict": True}` and
  `{"strict": 1}` as the same config, which they are not — a transform reading that
  key may behave differently for each.
- **`5` and `5.0` are different configs.** Numerically equal, but two authors wrote
  different scalar types, and the fail-closed reading is to make the disagreement
  visible (raise) rather than silently pick one for the manifest.
- **No float tolerance, ever.** No `math.isclose`, no epsilon anywhere in the
  comparison. `CLAUDE.md` §4 requires byte-identical output from identical config;
  an approximate comparison would let two genuinely different band edges resolve as
  "equal" and then arbitrarily record only one of them.

One function, `canonical_config`, unit-tested directly and used by both the
resolver's tie check and the startup validator's union tie-freedom check, so the two
call sites cannot drift into disagreeing about what "equal" means.

## Decision — ladder monotonicity, and why "must end in suppression" was rejected

New startup check: for every declared ladder, `rank(levels[i].action) >=
rank(levels[i+1].action)` for every adjacent pair — a ladder may only move from less
restrictive toward more restrictive as its level index increases, never loosen on
escalation. Checked across **all** declared levels (not just level 0), since the
whole point is to catch a authoring mistake before a future Phase 3 escalation walker
ever executes level 1+.

**Deliberately not required to end in `suppress_column`.** All three shipped packs
(insurance, hr, healthcare) ship one-level ladders, several of them ending in
`passthrough` as an explicit, considered retention decision (e.g. a currency code or
row id judged safe to keep as-is). Requiring every ladder to terminate in
suppression would break all three packs to enforce a convention nothing in the
current design actually depends on — monotonicity (never loosening) is the
load-bearing property; "must eventually suppress" is not.

## Decision — per-check validation scope, stated explicitly, no blanket answer

`validate_policy_against_taxonomy(taxonomy, policy)` is the codebase's first
cross-file startup check, running four checks in order. Each check's docstring
states its own scope — there is no single blanket rule for "how deep do startup
checks look":

1. **Rank totality — all levels.** Cheap, and catches an unranked action long
   before a Phase 3 escalation would otherwise hit it on real data.
2. **Ladder monotonicity — all levels.** Same reasoning.
3. **Union tie-freedom — level 0 only, deliberately.** See below.
4. **Special-category justification — level 0 only.** Sound because of (2): if
   `levels[0]` is `suppress_column` (rank 0), every deeper level is rank 0 too (by
   monotonicity), so no deeper level can introduce a non-suppress action that would
   need a justification not already required at level 0.

**Union tie-freedom, bucket-wise, not winner-wise.** For each declared
`union_group`, every participant's level-0 candidate is resolved and grouped into
buckets by rank; **every bucket**, not only the winning (lowest-rank) one, must
internally agree on both action and canonical config, or the check raises, naming
the group, the rank, and every disagreeing rule id. Checking only the winning bucket
would let a rank-0 winner mask an unresolved tie among the group's rank-1 members —
a real bug class caught during design by working through a synthetic case with a
rank-0 member and two disagreeing rank-1 members: the full group resolves cleanly
(the rank-0 member wins outright), so a winner-only check sees nothing wrong, even
though the group is genuinely ambiguous about what its rank-1 candidates mean. This
is now a dedicated regression test
(`test_masked_tie_rejected_even_though_the_full_group_resolves_cleanly`).

**Why union tie-freedom stops at level 0.** Extending it to deeper levels requires
first deciding what escalation *means* for a union — does the winning candidate's
ladder escalate on its own, or do all candidates in the group escalate and
re-resolve together? That is a genuine Phase 3 design decision, and `CLAUDE.md` §6
is explicit that a later phase's component should not be built "because it seems
convenient." Guessing the semantics now to validate against them would bake an
unreviewed assumption into a startup check. This ADR records the honest scope
instead: the check is **complete at level 0** — because a union's candidate set is
always a subset of exactly one declared group, no level-0 tie reachable at
classification time escapes it — and makes no claim about deeper levels, which
neither Phase 1 nor Phase 2 ever reads. **This is a named obligation on whoever
builds Phase 3's escalation walker: this validator must be extended to match once
escalation semantics for unions are defined**, and this paragraph is where that
future author finds out it was left open on purpose.

## Decision — `PIPELINE_VERSION` → `"2"`, and what breaks for a Phase 1-shaped manifest holder

`manifest.PIPELINE_VERSION` moves from `"1"` to `"2"` — a breaking shape change,
stated explicitly rather than silently:

- `ColumnOutcome.category: str` → `categories: list[str]`;
  `matched_rule: str | None` → `matched_rules: list[str]`.
- `ColumnOutcome` gains `resolved_by: str` and `justification: Justification |
  None` (ADR 0014).
- `RunManifest.transform_config_version: int` → `policy_version: int`.
- `RunManifest` gains `columns_dropped_by_allowlist: list[str] = []` and
  `allowlist_entries_unmatched: list[str] = []` (ADR 0015).

Anything that parsed a Phase 1 manifest by field name (rather than treating it as
opaque JSON) breaks on all three renames and must branch on `pipeline_version` to
read old manifests, or accept that only v2-and-later manifests are supported. No
migration tool is provided in this phase — every manifest in the repository
(insurance, hr, and the new healthcare golden) is regenerated at v2 as part of this
change, and no external consumer of a v1 manifest is known to exist yet.

**Noted, not fixed:** `CLAUDE.md` §12 lists "config version, policy version and
domain pack version" as three things a manifest should carry; the current
`RunManifest` carries two (`domain_pack_version`, `policy_version`) — there is no
separate top-level engine/pipeline "config version" distinct from
`pipeline_version`. Recorded here rather than silently left unaddressed; not fixed
in this phase because no consumer currently needs the distinction and inventing a
third version field with no defined meaning would be worse than leaving the gap
documented.

## Decision — the transitional-accessor migration pattern

Through the middle of this restructure, `Classification.category`/`matched_rule`/
`matched_pattern` (the old singular fields) were kept alive as derived, read-only
`@property` methods (`categories[0]`, etc.) so every existing consumer kept working
unchanged while each was migrated to the plural fields one at a time. Once a grep
across `src/` and `tests/` confirmed zero remaining call sites of the singular
accessors, the properties were deleted in the same step that deleted
`find_best_match` (the old single-result matcher). This is the same
additive-then-subtractive pattern `CLAUDE.md` §13 calls for ("implement one
component at a time... never generate a whole phase in one pass") applied to a
field rename specifically: never break a consumer and a producer in the same
commit when a temporary shim can decouple the two.

One property of Pydantic v2 was discovered empirically during this migration, not
assumed: assigning to *any* attribute on a `frozen=True` `BaseModel` — including a
read-only property with no setter — raises `pydantic.ValidationError` ("Instance is
frozen"), not the `AttributeError` a plain Python property would raise. Verified by
direct execution before writing a test asserting it, per `CLAUDE.md` §14's
"mark every claim Verified or Not verified."

## Decision — CI and architecture-gate scope

`policy/` joins `--cov` in `.github/workflows/ci.yml`, alongside `transforms/`, **in
the same commit that creates the package** — `CLAUDE.md` §11's >90% coverage bar
names `transforms/` and `validate/`; moving resolution logic into `policy/` without
extending the gate in the same commit would satisfy the letter of the bar while
quietly lowering it, since the logic that used to live in `transforms/resolver.py`
(covered) would move somewhere uncovered. `policy/` also joins `SCANNED_DIRS` in the
banned-domain-term architecture test at the same time — `BANNED_TERMS` includes
`policy_number`, and the scan is substring and case-insensitive, so any `policy/`
docstring illustrating the term needs the existing `# noqa: domain-example` marker
convention rather than a silent allowlist addition.

A pre-existing, unrelated gap was found and fixed alongside this work, not created
by it: `transforms/` itself had never been added to CI's `--cov` in Phase 1, despite
being checked manually throughout that phase. Closed in the same pass that added
`policy/`, as one coherent CI update rather than two.

## Alternatives considered

- **Keep `transforms/resolver.py`/`transforms/transform_config.py` and extend them
  in place** rather than a new `policy/` package: rejected — ADR 0008 pre-authorised
  the eventual replacement, and the shape change (multi-category resolution,
  cross-file validation, `Justification`) is substantial enough that a fresh,
  purpose-named package reads better than an incrementally-mutated Phase 1 module.
- **Approximate float comparison in `canonical_config`** (some epsilon): rejected —
  see "no float tolerance," above.
- **A single top-level "config version" field** to satisfy `CLAUDE.md` §12 literally:
  rejected for now — see "noted, not fixed," above; would add a field with no
  defined meaning ahead of an actual need.
- **Extending union tie-freedom to all levels now**, guessing at Phase 3 escalation
  semantics: rejected — see "why union tie-freedom stops at level 0," above.

## Consequences

- Every manifest produced by this codebase from this point forward is v2-shaped;
  any external tooling reading manifests must be updated in lockstep or gated on
  `pipeline_version`.
- A Phase 3 author building the escalation walker inherits a named, written
  obligation to extend union tie-freedom checking past level 0 — this ADR is where
  they will find it, rather than discovering the gap by triggering it on real data.
- `docs/adr/0008` (transform_config routing) and `docs/adr/0012` (multi-category
  deferred) are both superseded by this ADR and ADR 0013 respectively — see the
  supersede notes added to each.
