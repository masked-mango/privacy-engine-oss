# 0039 — Faker-based synthetic generation: domain-agnostic, config-declared

## Context

`PHASE_7_PLAN.md` §1 asks for Faker-based synthetic data generation for
non-prod fixtures, "effectively what `scripts/generate_golden_dataset.py`
already does." That script is hand-rolled Python — one function per
domain pack (`generate_insurance_dataset`, `generate_hr_dataset`, ...),
hardcoded value pools, no Faker involved. It exists to produce the
committed golden fixtures byte-comparison tests depend on, and must not
change (changing it would break every golden test's expected output).

Two designs were possible for the new capability: extend that script in
place (Faker calls swapped in for `random.choice`, still one Python
function per pack), or build a genuinely domain-agnostic mechanism.
Presented to the user as an explicit fork; the domain-agnostic design was
chosen.

## Decision 1 — a new, separate capability, not a replacement of the golden generator

`scripts/generate_golden_dataset.py` is untouched. The new capability —
`synth/` (config + generator) plus `cli.py`'s `generate-synthetic`
command — is additive: a domain pack that declares a `fixtures.yaml` gets
Faker-based fixture generation; the golden generator keeps producing the
exact, committed, byte-compared fixtures it always has. Two different
jobs (self-service non-prod fixtures vs. regression-test golden data)
that happen to both produce "synthetic CSVs" but have opposite
requirements — one must vary freely with `fixtures.yaml` edits, the other
must never change without a deliberate, reviewed golden-file update.

## Decision 2 — every generated column is explicitly declared; no inferred fallback

`domains/<pack>/fixtures.yaml` declares, per column, a Faker provider
name and its keyword arguments. A field absent from the file is simply
never generated — there is no dtype-driven or category-driven default
that silently fabricates a column nobody asked for. This mirrors the
project's own established "declared, never inferred" instinct
(`CLAUDE.md` §2: structured-code format is declared per pack, never
sniffed from data) applied to a new surface. An earlier sketch of this
design (shown to the user for the scope decision) included a `defaults`
block for dtype-driven fallback generation; dropped during implementation
as unnecessary indirection once the "declare everything" alternative was
worked through — a pack's field list is short enough that full
declaration costs little and removes an entire category of "why did this
column get generated that way" question.

## Decision 3 — the generator resolves providers dynamically, not against a maintained allowlist

`generate_synthetic_dataset()` calls `getattr(fake, spec.provider)` at
generation time rather than validating `provider` against a hardcoded
list of "real" Faker methods. Faker's provider set is large,
locale-dependent, and changes across Faker releases — maintaining a
parallel list here would drift (`CLAUDE.md` §8's "parallel lists drift"
instinct, applied to a third-party API surface instead of an internal
one). The one guard applied: `FieldFakerSpec`'s own validator rejects a
provider name that is empty or begins with `_` (private/dunder), and the
generator raises `FixtureConfigError` — never a raw `AttributeError` or
`TypeError` — if the resolved attribute doesn't exist, isn't callable, or
rejects the declared params. Fails closed before any partial DataFrame is
built: a bad field's error aborts generation entirely, never silently
skips that one column.

## Decision 4 — `FixtureConfigError` reuses `PolicyError`'s exact two-mode shape

One error class, not two: `reason` alone for a field-level failure
(`synth/generator.py`, where `reason` already names the field), `reason`
+ `path` for a file-level failure (`synth/config.py`'s loader). Mirrors
`core/errors.py`'s existing `PolicyError` precisely rather than
inventing a new shape.

## Decision 5 — deterministic via a per-call, seed-instanced Faker, never the global seed

`Faker(locale)` then `fake.seed_instance(seed)` — never the process-global
`Faker.seed()` classmethod. An instance seed is isolated to this one
call; nothing else touching Faker's global RNG state (a different pack's
generation earlier in the same process, a test running before this one)
can perturb it. Mirrors `scripts/generate_golden_dataset.py`'s own
per-pack `random.Random` instances, built for the identical reason (that
script's own comment records a real regression this isolation prevents:
growing one pack's row count silently regenerated an unrelated pack's
data when both drew from one shared `random.Random`).

## Decision 6 — the claim-vocabulary scan gains "synthetic != non-personal," narrowly

`PHASE_7_PLAN.md` §1's central finding: Faker output IS non-personal by
construction (pure fabrication, no real record as input) — a true,
reviewed claim. SDV output (a later, optional capability) is NOT, until
measured. `tests/architecture/test_claim_vocabulary.py` gains three
phrases (`"non-personal"`, `"not personal data"`, `"no re-identification
risk"`) that catch the *unqualified* form of this claim wherever it
appears in `src/privacy_engine/` — including this module's own,
deliberately reviewed and marked, statement of the Faker-specific case.
The scan cannot itself distinguish "Faker is non-personal" (true) from
"synthetic is non-personal" (false, the overclaim) — that discrimination
is exactly what the marker-and-human-review mechanism exists for,
identical in kind to how "pseudonymised, NOT anonymised" already works
elsewhere in this codebase.

## Decision 7 — `domains/insurance/fixtures.yaml`'s quasi-identifier pools are deliberately bounded

The first real `fixtures.yaml` written (for `insurance`) initially used
`fake.postcode()` (thousands of real UK postcodes) and an 18–95 age range
for `date_of_birth`. Run through the real pipeline, this suppressed **all
600 rows** — every row landed in a quasi-identifier group of size 1,
below `k=5`. Not a bug: `suppress_rare` is measuring real risk correctly
against genuinely high-cardinality synthetic quasi-identifiers. But it
produced a degenerate, uninformative demonstration. Fixed by bounding
`postcode` to an explicit 8-value pool and narrowing the age range to
21–76 — mirroring `scripts/generate_golden_dataset.py`'s own deliberate
choice of 8 fixed postcode areas, verified (that script's own comment)
to leave "~86% of rows surviving k=5" at n=600. Re-run: 594/600 rows
survive, `gate_decision=approve`, real (non-zero) risk scores. Verified
by actually running the real CLI command through the real pipeline
against a live composite-score/gate calculation, not assumed from the
config alone.

## Consequences

- New runtime dependency: `faker` (`^40.36.0`) — justification: the
  brief names it explicitly; it ships its own `py.typed` marker (no mypy
  stub override needed, unlike `presidio`/`spacy`).
- New CLI command: `generate-synthetic --domain-pack <pack> [--domains-root]
  [--output-path] [--output-format csv|parquet] [--row-count] [--seed]`.
- `synth/` is not added to `tests/architecture/test_no_domain_terms_in_core.py`'s
  scanned directories — that scan covers `core/`, `transforms/`,
  `validate/`, `io/`, `policy/` specifically (the pipeline layers a
  domain term could silently corrupt); `classify/`, `observability/`,
  `jobs/`, and `api/` are domain-agnostic by the same design discipline
  without being in that specific list, and `synth/` follows the same
  precedent — its own code contains no domain-specific name by
  construction (field names live only in `fixtures.yaml`, data not code).
- `synth/` reaches 100% line/branch coverage; the whole suite is 967
  tests passed (real Vault), six-package gate at 97.22%, all 20
  architecture tests green.

## Alternatives considered

- **Inferring a Faker provider from a field's classified `Category` or
  `FieldDType`.** Rejected — a category alone doesn't determine value
  *shape* (a direct identifier could be a name, an SSN, or a postcode,
  each needing a different provider), and inference would violate the
  declared-not-inferred principle this whole design otherwise follows.
- **Maintaining an explicit allowlist of valid Faker provider names.**
  Rejected per Decision 3 — a parallel list against a large,
  version-dependent third-party API that would drift on every Faker
  upgrade, for a benefit (catching a typo slightly earlier) the
  `getattr`-plus-`FixtureConfigError` approach already delivers at
  generation time.
- **A `defaults` block for undeclared fields**, shown in the scope
  question's own preview and initially planned. Dropped during
  implementation per Decision 2 — full declaration is simple enough at
  real pack scale (16 fields for insurance) that the added indirection
  wasn't earning its complexity.
