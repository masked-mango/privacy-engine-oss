# 0024 — Free-text release, the gate's blind spot, and the two leakage scans

## Context

Phase 3's five validation checks (`k_anonymity`, `uniqueness`, `prosecutor_risk`,
`marketer_risk`, `journalist_risk`) all measure **quasi-identifier linkage risk**
over structured columns. None of them look inside a free-text cell's content — there
is no check that could meaningfully score "how much residual PII survived NER
redaction" the way `k_anonymity` scores group sizes. A pack that redacts free text
and gets a clean composite score has told you nothing about redaction quality; the
gate would be structurally blind to it. This is the same shape of blind spot Phase 3
decision 14 already found and fixed once, for a different case: a released direct
identifier (e.g. insurance's confirmed `ssn_exact → passthrough`) is invisible to
every quasi-identifier-linkage check by design, so `direct_identifiers_released` was
added to the manifest — recorded, never scored, so at least the fact of the release
is auditable even though no check measures it.

Recall makes this worse than a simple "add another recorded-not-scored field," though
(PHASE_4_PLAN.md §0.1): recall **cannot be measured at runtime**. There is no ground
truth in production free text — the whole reason the labelled corpus
(`tests/fixtures/redaction_corpus.json`) exists as a separate, offline asset. A
naive `min_redaction_recall` check that tried to compare against something computed
during the run would have nothing real to compare against.

## Decision

### `min_redaction_recall` as a fail-closed startup check against a committed artifact

The benchmark becomes a **committed release artifact** the engine consults at
startup, never at runtime: `tests/fixtures/redaction_benchmarks.json`
(`docs/adr/0022`'s sweep script), keyed by
`(model_name, model_version, threshold, recognizer_set_hash)`. When a pack's
`policy.yaml` routes any rule to `redact_free_text`, `policy/validator.py`'s
`_check_redaction_recall_benchmarked`:

1. Computes the pack's actual lookup key from its resolved config and
   `recognizers.yaml` (`recognizer_set_hash`, `transforms/recognizers.py`).
2. Looks it up in the loaded benchmark artifact. **No entry ⇒ `PolicyError`** — an
   unbenchmarked configuration may not release free text.
3. Checks every declared floor — `validation.min_redaction_recall` (overall) and/or
   `validation.min_redaction_recall_per_entity` (per entity type) — against the
   entry's recall. **An unmeasured (`None`) recall against a declared floor is
   treated as a floor miss, never a silent pass** — `RedactionMetrics.recall`
   (`transforms/redact.py`) is `None`, not `0.0`, specifically when the corpus had
   nothing to measure a given entity type against, and a declared floor for that
   type must fail closed rather than being vacuously satisfied.
4. Any miss ⇒ `PolicyError` naming exactly which floor and entity type failed.

This makes "someone bumped the spaCy model and shipped" a **startup failure**, not a
silent accuracy regression discovered months later — the single most likely way this
capability degrades over time, per PHASE_4_PLAN.md §0.1. Both `insurance` and `hr`
declare floors with real margin below their measured values (0.85 against a measured
0.953, insurance additionally declaring `PERSON`/`EMAIL_ADDRESS` per-entity floors at
0.9 against measured 0.967/1.0) — deliberately not floor-hugging, so a small
model/corpus drift doesn't immediately block a release on a rounding difference.

### Decision 14's pattern, extended

`RunManifest` gains `free_text_columns_released` (output columns whose resolved
action is `redact_free_text`, empty for the common case of a pack that never uses
it) and `redaction_benchmarks_consulted` (one entry per distinct benchmark lookup key
actually used, each carrying the `overall_recall` that authorised the release) —
recorded for every run that releases free text, the same "at least the fact is
auditable" pattern `direct_identifiers_released` established, extended to a
capability where the underlying number cannot be re-derived from the output alone.
The two fields are constrained to be empty or non-empty together (a manifest
`model_validator`, not just a docstring convention) — a release with no consulted
benchmark, or a consulted benchmark backing no released column, is a manifest bug,
not a valid state.

### Two leakage scans, named distinctly (never conflated)

Decision 3's requirement, and the reason two separate test files exist rather than
one extended one:

| Scan | File | Runs over | Covers | Asserts |
|---|---|---|---|---|
| **Redaction-quality** (pre-gate) | `tests/integration/test_redaction_quality.py` | the transform directly, against the labelled corpus | every pack's recognizer configuration, **including healthcare** (which has neither a `recognizers.yaml` nor a free-text column this phase — included specifically to make the point that this scan's scope is set by "does a configuration exist to test," never by a gate decision) | the redactor removed what it **detected** — not everything planted; a <100% recall model is expected and is `min_redaction_recall`'s job to floor, not this scan's |
| **Release guarantee** (post-write) | `tests/integration/test_leakage.py` | the written artefact + manifest + captured logs | **approving packs only** (`insurance`, `hr` — healthcare is absent from the parametrize list entirely, not merely skipped at runtime) | nothing planted reached anything that actually left the engine |

**A blocked pack's clean pre-gate scan is not a release assurance — there was no
release.** This is stated in both test files' module docstrings and enforced
structurally: healthcare is a real parametrize-list entry in the redaction-quality
scan and a real *absence* from the release-guarantee scan's parametrize list, not a
runtime branch in either — a reader scanning the test file's own parametrization sees
the scope difference without needing to trust a comment.

**A genuine bug this distinction caught in practice**, worth recording because it
validates the design rather than being hypothetical: Phase 4 Step 9's golden-dataset
enrichment initially drew note-embedded `{person}` placeholder names from the *same*
pool as the `first_name`/`last_name` structured columns. Because NER's recall is
genuinely below 100%, some rows' embedded name went undetected, leaking the exact raw
value the structured column's own pseudonymisation was separately protecting — caught
immediately by the release-guarantee scan (a real, zero-tolerance failure), and fixed
by using a disjoint name pool for note rendering rather than by weakening either
scan's contract. The redaction-quality scan's job was never to catch this class of
error — imperfect NER recall on an embedded name is exactly what it is designed to
tolerate — and it correctly did not flag it; the release-guarantee scan's job was
precisely to catch a raw value reaching the output, and it did.

## Alternatives considered

- **One combined leakage scan, gated by risk_level**: rejected — decision 3's
  explicit requirement, and the bug above demonstrates why: a combined scan would
  need to somehow tolerate *some* raw-value leakage (from imperfect NER) while still
  catching *other* raw-value leakage (from an engineering bug), which is not a
  distinction risk_level or any single pass/fail threshold can express. Two scans
  with two different zero-tolerance-vs-recall-floored contracts is the only design
  that keeps both guarantees crisp.
- **Measure recall at runtime, against whatever text is actually released**:
  rejected outright — no ground truth exists in production free text; there is
  nothing to compare against.
- **Treat an unmeasured (`None`) per-entity recall as satisfying any floor (a
  permissive default)**: rejected — this would let a pack declare a floor for an
  entity type the corpus never actually tested, creating the appearance of a checked
  guarantee where none exists. Failing closed on `None` forces the corpus to
  actually cover a floor before the floor is declared.
- **Skip `redaction_benchmarks_consulted` and only record the columns released**:
  rejected — `free_text_columns_released` alone tells an auditor *that* text was
  released, not *what recall was measured when it was authorised*; the second field
  is what makes the manifest independently re-verifiable against
  `tests/fixtures/redaction_benchmarks.json` without re-running anything.

## Consequences

- Every pack routing to `redact_free_text` now carries two extra, coupled
  obligations: keep `recognizers.yaml` and the committed benchmark artifact in sync
  (editing one without re-sweeping the other is a startup failure by design, not a
  bug), and declare `min_redaction_recall` floor(s) that are real, not decorative.
- `tests/unit/test_policy_validator.py::test_real_packs_validate_cleanly` now passes
  real `recognizer_set_hash`/`redaction_benchmarks` for `insurance`/`hr` (loaded from
  the real files, not synthetic ones) — this test would have caught the benchmark
  artifact going missing or drifting out of sync with either pack's actual
  configuration.
- A future pack (e.g. a healthcare notes column, if that product decision is ever
  revisited) inherits this same two-scan, benchmark-gated shape automatically — no
  new engine code, only a `recognizers.yaml` (optional), a `policy.yaml` rule, a
  sweep run, and floor(s) declared with real margin.
