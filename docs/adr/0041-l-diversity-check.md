# 0041 — l-diversity check: shared degenerate-state extraction, `l`/`l_threshold` alias

## Context

`PHASE_7_PLAN.md` §4 asks for an l-diversity check (yes; jurisdictions
deferred to a named Phase 8). k-anonymity alone measures whether a
quasi-identifier group is large enough to hide among; it says nothing
about whether the sensitive attribute inside that group is itself
diverse. A group of 5,000 records sharing one quasi-identifier
combination fully satisfies any realistic `k`, and still discloses the
sensitive value outright if every member happens to share it — the
"homogeneity attack." l-diversity measures that second, distinct thing:
for each quasi-identifier group, how many distinct sensitive-attribute
value combinations appear.

## Decision 1 — score is a rate, mirroring k_anonymity.py's shape exactly

`rows_in_violating_groups / rows_total`, not a raw count and not
"fraction of groups below `l`" — a dataset-size-independent number,
comparable across runs the same way `validate/k_anonymity.py` already is
(docs/adr/0018's reasoning, applied identically here). `LDiversityCheck`
is a structural sibling of `KAnonymityCheck`, not a new shape.

## Decision 2 — the four shared degenerate states are extracted, not duplicated

`validate/group_sizes.py`'s `compute_group_sizes()` already encoded a
four-state precedence chain (`NO_COLUMNS_RELEASED` → `EMPTY_OUTPUT` →
`NO_QUASI_IDENTIFIERS_DECLARED` → `NO_QUASI_IDENTIFIERS_IN_OUTPUT`) that
every pre-existing check depends on identically (PHASE_3_PLAN.md §3.3:
"every check maps the SAME DegenerateState to the SAME verdict, or five
checks silently disagree about why a run scored zero"). l-diversity needs
that exact same first-pass check before layering two of its own
additional preconditions on top — duplicating the chain byte-for-byte
would let the two copies drift on a future edit. Extracted
`shared_degenerate_state()` out of `compute_group_sizes()` (which now
calls it internally); verified behavior-preserving against all 52
existing tests across `test_group_sizes.py`,
`test_k_anonymity.py`/`test_uniqueness.py`/`test_prosecutor_risk.py`/
`test_marketer_risk.py`/`test_journalist_risk.py` before writing a single
line of `l_diversity.py`.

## Decision 3 — the two new sensitive-attribute states stay local, not folded into the shared enum

`SensitiveAttributeDegenerateState` (`NO_SENSITIVE_ATTRIBUTES_DECLARED`,
`NO_SENSITIVE_ATTRIBUTES_IN_OUTPUT`) lives inside `l_diversity.py` itself,
not added to `validate/models.py`'s shared `DegenerateState`. That enum's
whole value is "all five — now six — checks score a given state
identically"; the other five checks have no sensitive-attribute
precondition at all, so folding these two in would make `DegenerateState`
itself a lie for every check that isn't l-diversity. The precedence is
fixed: the shared four run first (via `shared_degenerate_state()`), then
these two, mirroring exactly how `quasi_identifiers` is checked before
anything QI-grouping-specific happens.

## Decision 4 — `sensitive_attributes` resolved from classification provenance, never inferred, exactly like `quasi_identifiers`

`orchestrator.py` resolves `sensitive_attributes` the identical way it
already resolves `quasi_identifiers` (PHASE_3_PLAN.md §4.1's "from
classification, never inference," applied to the new surface): `{c.field_name
for c in classifications if Category.SENSITIVE_ATTRIBUTE in c.categories}
& set(collected.columns)` — categories carried on each classified field,
intersected with whatever actually survived transformation into this
run's output. `any_sensitive_attributes_declared` is resolved the same
way `any_quasi_identifiers_declared` is: whether the taxonomy declares
any `SENSITIVE_ATTRIBUTE` rule at all, independent of whether anything
matching survived into this run.

## Decision 5 — multiple sensitive-attribute columns combine as one struct tuple

When more than one column carries `SENSITIVE_ATTRIBUTE` and survives into
the output, diversity is measured over `pl.struct(sensitive_attributes).n_unique()`
— the combined tuple per row, not an arbitrary "pick the first column."
Two rows that differ in `medication` but agree on `diagnosis` are
genuinely distinct combinations and must count as such; collapsing to one
column would understate real diversity and overstate the violation rate.
Verified directly: a three-row group sharing `diagnosis="flu"` but
varying `medication` across all three rows scores `min_diversity=3`, not
`1`.

## Decision 6 — `l` unset is always `COULD_NOT_RUN`, no fallback source

`k_anonymity` has a fallback: `validation.k` or `suppress_rare.k`, either
satisfies "k declared." l-diversity has no equivalent second source —
`validation.l` unset means `l_threshold` is `None` and the check reports
`COULD_NOT_RUN` / `l_not_declared`, unconditionally. No silent default
threshold; CLAUDE.md §1 rule 5's "no transform resolved ⇒ suppress /
block" instinct applied to a validation check instead of a transform.

## Decision 7 — the YAML key is `l`, the Python attribute is `l_threshold`

`policy.yaml`'s natural key is the bare `l` (matching `k`'s own
precedent). But a bare `l` as a Python identifier is ruff's own E741
(ambiguous-with-digit-one/letter-I) — caught twice: once as a local
variable inside `l_diversity.py`'s scoring function (fixed by naming it
`l_threshold` throughout), once as `ValidationConfig`'s pydantic field
name itself. Fixed the field with `Field(default=None, alias="l")`,
Python attribute `l_threshold` — the identical alias technique already in
use for `DatabaseSourceConfig.schema_name` (Phase 7 Step 2, YAML key
`schema`, Python attribute `schema_name`, since `schema` collides with a
pydantic `BaseModel` method). `populate_by_name=True` added to
`ValidationConfig.model_config` so the Python-side name works in tests
and any future non-YAML construction, not just the YAML-sourced alias
path.

## Decision 8 — startup coherence check mirrors `population_size`'s, stops at the same line

`_check_validation_l_diversity_coherent(policy)`: if `l_threshold` is
declared, it must be positive — the same bar `SuppressRareConfig.k`
already enforces for k-anonymity's own threshold, checked at startup
before any data is read. It does not (cannot) check whether any group's
actual diversity reaches `l` — that depends on real data and is exactly
what the check itself measures at run time. Mirrors
`_check_validation_population_size_coherent`'s own documented boundary
precisely.

## Consequences

- New file `src/privacy_engine/validate/l_diversity.py` (100% line/branch
  coverage), registered in `validate/registry.py`'s `REGISTRY` (now six
  checks).
- `validate/_config.py` gains `require_str_list()`, the same
  raise-don't-default discipline as `require_bool`/`optional_int`.
- `validate/group_sizes.py` refactored (not just extended):
  `shared_degenerate_state()` extracted, `compute_group_sizes()` now a
  thin wrapper over it. Behavior-preserving, verified against all 52
  pre-existing dependent tests before and after.
- `policy/schema.py`'s `ValidationConfig` gains `l_threshold: int | None
  = Field(default=None, alias="l")`; `policy/validator.py`'s
  `_KNOWN_CHECK_NAMES` and its registry cross-check test both extended to
  six names; new `_check_validation_l_diversity_coherent`.
- `orchestrator.py`'s validate section gains a `sensitive_attributes`/
  `any_sensitive_attributes_declared` resolution block mirroring
  `quasi_identifiers`'s, threaded through `_check_config`'s extended
  signature.
- Two claim-vocabulary false positives fixed by rewording (not marking):
  `group_sizes.py`'s "data is safe to group on" → "the frame is
  non-degenerate and ready to group on"; `l_diversity.py`'s module
  docstring "a fully k-anonymous group" → "a group that fully satisfies
  k-anonymity" — both were accurate statements the substring scanner
  flagged as false positives on "safe"/"anonymous," not real overclaims,
  so reworded rather than marked `# noqa: claim-reviewed`.
- Full suite: 1047 passed, 2 skipped (Postgres unavailable in this
  environment, unrelated to this step) with real Vault; six-package
  coverage gate at 97.31%; `ruff check`/`ruff format --check`/`mypy
  --strict` all clean; all 20 architecture tests (4 files — the 5th,
  dashboard-boundary, is Step 4's) green.

## Alternatives considered

- **Folding `SensitiveAttributeDegenerateState` into the shared
  `DegenerateState` enum.** Rejected per Decision 3 — breaks the "all
  checks score a given state identically" contract for the five checks
  that have no sensitive-attribute concept at all.
- **A single hardcoded sensitive-attribute column name.** Rejected —
  contradicts CLAUDE.md §2's domain-agnosticism rule as directly as a
  hardcoded quasi-identifier list would; resolved from provenance instead
  (Decision 4).
- **Picking the first sensitive-attribute column when several exist.**
  Rejected per Decision 5 — understates real diversity and produces a
  score that doesn't reflect what actually protects the group.
- **A `k`-style dual fallback source for `l` (e.g. reusing
  `suppress_rare.k`'s slot).** Rejected — `suppress_rare.k` is a
  transform-stage grouping parameter with no natural connection to a
  diversity threshold; conflating them would make one YAML number do two
  semantically unrelated jobs.
