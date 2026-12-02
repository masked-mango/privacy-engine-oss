# 0021 — Free-text redaction is a Transform, not a Classifier

## Context

`PHASE_BRIEFS.md`'s Phase 4 brief said, before this ADR corrected it: "Presidio +
spaCy behind the **existing classifier interface** — this is why Phase 0 defined the
protocol." `CLAUDE.md` §5's repo-layout comment made the same claim: `classify/` —
"Phase 4 adds NER behind the same interface." Both are false, and both were corrected
in the same documentation commit this ADR belongs to (`CLAUDE.md` §5, two sentences;
`PHASE_BRIEFS.md`'s Phase 4 brief) — this ADR is the record of why, not just the
correction.

`core/types.py`'s `Classifier` protocol operates on `list[Field]` and returns
`list[Classification]` — schema only. `core/models.py`'s `Field` docstring is explicit
that it never holds a cell value: it is `(name, dtype, position)`, nothing else.
`Classification` likewise carries `field_name`, `categories`, `matched_rules`,
`matched_patterns`, `domain_pack`, `confidence` — a verdict about a *column*, never
about any individual value in it. NER fundamentally needs the opposite: the actual
cell text of every row, to find names, places, and organisations inside it. There is
no way to route that through a protocol that structurally cannot carry a value.

## Decision

`RedactFreeTextTransform` implements the **Transform** protocol
(`transforms/redact.py`), exactly like `pseudonymise`, `generalise_*`, and
`suppress_column`. It runs after classification has already routed a `free_text`
column to `redact_free_text` in `policy.yaml`, and it operates on the real
`pl.LazyFrame` column — the only place in the pipeline where cell text is ever in
scope.

**`Classification` gained no value-carrying field.** The temptation, given NER
"classifies" spans within a document, is to extend `Classification` with something
like `detected_entities: list[...]` and call it a richer classification result. This
was deliberately rejected: `Classification` is a manifest-adjacent audit record
(`manifest.py`'s `ColumnOutcome` carries `categories`/`matched_rules` straight from
it), and CLAUDE.md §1 rule 1 forbids a raw sensitive value anywhere near a log or a
manifest. Adding entity spans (which are pointers into the raw text, effectively as
sensitive as the text itself once combined with the document) to a struct that
already flows toward audit output would be building the leak directly into the
schema. Asserted structurally, not just by convention:
`tests/unit/test_models.py::test_field_carries_no_value_bearing_field` and
`::test_classification_carries_no_value_bearing_field` pin each model's exact field
set against a hand-audited allow-list, so a future addition must be a conscious,
reviewed edit to the test, not something that passes by accident.

**`TextEntityCount` is counts only, by the same reasoning, one level down.**
`transforms/redact.py`'s `TextEntityCount` model (`entity_type`, `count`,
`min_score`, `max_score`) exists for structured logging ("14 PERSON entities redacted
from column X") and is never returned outside the module, never written to a
manifest. PHASE_4_PLAN.md §2.1's stated reasoning: an offset plus the source document
reconstructs the value exactly; an offset *alone* still leaks position and length.
Counts by type answer every legitimate audit question — how much redaction happened,
of what kind — without carrying anything that could be combined with the document to
recover a span.

**CLAUDE.md §9's "a regex pass is not redaction" applies to pack recognizers
specifically, not just to NER's absence.** `domains/<pack>/recognizers.yaml`
(`transforms/recognizers.py`) declares regex `PatternRecognizer`s for structured
domain identifiers — `POLICY_NUMBER`, `CLAIM_ID`, `EMPLOYEE_ID` — registered into the
same Presidio `AnalyzerEngine` as the NER pass, never as a standalone substitute for
it. Regex is exactly right for a fixed-format code (deterministic, no training-data
dependence, effectively 100% recall against a well-formed pattern) and exactly wrong
for a person's name (unbounded vocabulary, context-dependent). `redact_free_text`
always runs both passes together; there is no configuration that runs recognizers
without NER, or NER without a pack's recognizers if any are declared — because "we
added recognizers" is precisely the sentence that could later be mistaken for
completeness on its own.

## Alternatives considered

- **Extend `Classifier`/`Classification` to carry per-value entity detections**:
  rejected — see above; this bakes a leak surface directly into a struct that already
  flows toward the manifest, and blurs a protocol whose whole value is that it is
  schema-only.
- **A new `Redactor` protocol, distinct from `Transform`**: rejected as unnecessary
  indirection. `redact_free_text` needs exactly what `Transform.apply()` already
  provides — `(data: pl.LazyFrame, classifications, config) -> pl.LazyFrame` — and
  CLAUDE.md §5 already says not to build a general-purpose engine abstraction layer
  speculatively. One `Protocol` per seam is enough, and the Transform seam already
  fits.
- **Store detected spans in the quarantine sidecar instead of a manifest field**:
  never seriously considered — the sidecar (`transforms/_quarantine.py`) is stripped
  before any Sink sees the frame and exists only to tally quarantine counts; using it
  to carry entity spans would still mean spans exist in memory alongside the frame
  for longer than necessary, for no benefit `TextEntityCount`'s aggregate counts
  don't already provide.

## Consequences

- `redact_free_text` resolves through `transforms/registry.py` and
  `policy/resolver.py`'s `_ACTION_RANK` exactly like every other action —
  **dispatch** never branches on the action name (`get_transform(action)` is the
  only lookup, uniformly, for every action). `orchestrator.py` does contain two
  `if action == "redact_free_text"` conditionals, neither of them dispatch: one
  injects the pack's `recognizers` into `runtime_config` (the same established
  pattern as `if action == "pseudonymise": runtime_config["key"] = hmac_key`,
  config injection scoped to the one action that needs it, not a routing
  decision), and one computes the manifest's `free_text_columns_released` field
  from already-resolved actions. Neither replaces or duplicates the registry
  lookup.
- `classify/` has zero code changes from Phase 4 — verified by `git diff --stat`
  against `src/privacy_engine/classify/` showing nothing, the same gate this
  project's phase transitions have used since Phase 2.
- Any future free-text capability that seems to want a `Classification` extension
  (e.g. per-value confidence scoring) should re-read this ADR first: the schema-only
  boundary is deliberate, not an oversight waiting to be filled in.
