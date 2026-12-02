# 0017 — `SuppressionReport`: counts and sizes only, never a group's actual value combination

## Context

`transforms/suppress.py`'s `SuppressionReport` (ADR 0009) originally carried a
`violations: list[QuasiGroupViolation]` field, where each `QuasiGroupViolation`
recorded `group_values: dict[str, str | None]` — the literal quasi-identifier value
combination of every group that violated `k`, plus its size.

Under `strategy="drop"` (the default), those rows were removed from the released
data specifically *because* they were too identifying to keep. Recording the same
combination in the manifest afterwards put it right back: a size-1 violating group's
`group_values` is the literal statement "there existed exactly one subject with age
band X in district Y" — the fact suppression had just deliberately erased from the
data, reconstructed in the audit artefact instead. The values are post-generalisation
(a band, a truncated code), not raw input, so this was never a `CLAUDE.md` §1.1 raw-value
breach — but it is a distinct failure of the same *kind*: re-identification-relevant
information ending up somewhere it shouldn't, in a file that will typically travel
further than the data it describes ever does. Phase 3, whose entire purpose is
measuring and reasoning about exactly this class of risk, is the phase that should
have an opinion about it, and does.

## Decision

`QuasiGroupViolation` is deleted, not deprecated (`CLAUDE.md` §10: no shims). Its
replacement fields sit directly on `SuppressionReport`:

```python
violation_size_histogram: dict[int, int]   # group_size -> number of violating groups
smallest_violating_group_size: int | None  # None when nothing violated
```

`quasi_ids: list[str]` — column *names* — is unchanged and stays; a schema fact is
always safe to write, unlike a data fact.

**Why a histogram, not a sorted list of violation sizes.** A sorted list of every
violating group's size is close to a fingerprint of the group-size distribution and
tells an operator nothing a histogram doesn't. `{1: 12, 2: 5}` — "twelve groups of
one, five of two" — is the actionable form: it answers "how bad is the violation"
completely, as a pure count structure with no pointer back into the data. This
directly mirrors `core/models.py`'s `CheckResult.detail` constraint from the same
phase (Phase 3 §2.1's rule, applied consistently to both new and pre-existing report
surfaces): counts, rates, and column names, never a value combination.

**Computed without the values ever leaving the query.** `suppress_rare`'s
implementation deduplicates violating rows down to one row per distinct violating
combination (`unique(subset=quasi_ids)`), then immediately groups *that* by size
alone (`group_by(_GROUP_SIZE_COLUMN)`) — the quasi-identifier columns are never
selected again after the dedup step. This isn't just "the report doesn't include the
values" as an output-shaping choice; the values structurally never reach a point in
the computation where they could be written out.

**Serialisation is byte-stable, verified.** `dict[int, int]` serialises to JSON with
string keys; the histogram is built key-sorted (ascending by group size) so this
doesn't rely on an assumption about Pydantic's own dict-ordering behaviour —
`tests/unit/test_suppress_rare.py::test_histogram_json_keys_are_sorted_ascending_for_byte_stability`
asserts the actual JSON key order directly, deliberately feeding rows in a shuffled
input order to prove the output order doesn't depend on it (`CLAUDE.md` §4).

## Blast radius, traced

- `transforms/suppress.py` — the model and `suppress_rare`'s construction of it, above.
- `manifest.py` — `SuppressionReport` is nested inside `RunManifest`; this rides the
  `PIPELINE_VERSION` → `"3"` bump already required for Phase 3's own new fields
  (`docs/adr/0019`), not a separate version bump on its own.
- **`TRANSFORM_COVERAGE.md`**'s `suppress_rare` worked example never showed
  `violations` in the first place (its example only ever demonstrated
  `k`/`quasi_ids`/`groups_total`/`groups_suppressed`/`rows_in`/`rows_out`/
  `rows_suppressed`, all unchanged field names) — no edit needed there.
- **ADR 0009** stated that `SuppressionReport`'s field names "match
  `TRANSFORM_COVERAGE.md`'s manifest example exactly." That sentence is now false for
  the fields ADR 0009 didn't itself show in the worked example; a supersede note
  points here.
- Golden manifests for all three packs, regenerated (`scripts/
  generate_golden_run_output.py`), not hand-edited.
- `cli.py`'s `run_cmd` never printed `violations`/group values to the console —
  confirmed by direct inspection before this change (grep for `s.rows_suppressed`,
  `s.k`, `s.strategy` — never `s.violations`), so this reshape closes a manifest-only
  exposure, not an additional console leak that had been shipping.
- `tests/unit/test_suppress_rare.py`, `tests/property/test_suppress_rare_properties.py`.

## Alternatives considered

- **Keep `violations` but redact the values** (e.g. hash them): rejected — a stable
  hash of a small, generalised value space (a handful of age bands × a handful of
  postcode districts) is trivially reversible by brute force; it would look like a
  fix while providing none.
- **Drop `groups_suppressed`/`smallest_violating_group_size` entirely, keep only the
  histogram**: rejected — `smallest_violating_group_size` is exactly the number an
  operator scans for first ("how close did we get"), and deriving it by hand from a
  serialised JSON histogram every time is needless friction for the single most
  commonly asked question about a suppression run.

## Consequences

- Any external tooling that parsed the old `violations`/`QuasiGroupViolation` shape
  breaks and must be updated to read `violation_size_histogram`/
  `smallest_violating_group_size` instead — a `pipeline_version` gate is the way to
  detect this, same as every other Phase 3 manifest shape change.
- `suppress_rare`'s report can no longer answer "which specific group violated" —
  only "how many groups of what size violated." This is the point, not a limitation
  to work around.
