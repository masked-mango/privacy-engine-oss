# 0015 — `output_allowlist`: data minimisation as a labelled subset of `columns_suppressed`

## Context

Every field-level decision through Phase 1 answers one question: "is this field
safe enough, in this form, to release?" A separate, legitimate question a policy
author sometimes needs to answer is: "does this recipient need this field at all?"
A field can resolve to a perfectly safe transform (a coarse date band, a
pseudonymised token) and still not belong in a specific output — a downstream
consumer contracted for three fields should not receive a fourth merely because the
engine judged it safe. `CLAUDE.md`'s data-minimisation framing and the Phase 2 plan
call for an explicit, declarative way to say "these are the only fields this run may
emit," independent of what each field would otherwise resolve to.

## Decision — `Policy.output_allowlist: list[str] | None`

A new optional field on `Policy`. `None` (the default, and the only value every
pre-Phase-2 pack config implicitly had) means unrestricted — existing behavior,
unchanged. When set, it is declared against **post-alias canonical field names** —
the same names the taxonomy and policy rules already use — because `io/sources/
aliasing.py` renames columns *before* classification, so the allowlist speaks the
same vocabulary as everything else in the pack rather than the raw source's column
names.

**Enforcement, in `orchestrator.py`, after normal action resolution:** for a field
whose resolved action is anything other than `suppress_column`, if that field's name
is not in `output_allowlist`, the action is forced to `suppress_column` regardless
of what `policy/resolver.py` returned. A field already resolving to
`suppress_column` for its own reasons is not touched or double-counted — the
allowlist has nothing to add there.

**Tracked as a labelled subset, not a separate bookkeeping path.** The forced field
is appended to both `columns_suppressed` (the existing, general "this column did not
reach the output" list) and a new `columns_dropped_by_allowlist: list[str]` (a
strict subset). One suppression mechanism, two labels: `columns_suppressed`
answers "what didn't make it," `columns_dropped_by_allowlist` answers "of those,
which were dropped only because this recipient didn't need them, not because no safe
transform existed." An auditor or a downstream consumer asking "did the engine fail
to protect this field, or did it simply decide this run didn't need it" reads the
second list, not a free-text reason code.

**An allowlist entry matching no field in the current run is recorded, not fatal —
`allowlist_entries_unmatched: list[str]`.** This mirrors the existing
`suppress_rare_skipped_rules` pattern (Phase 1): different input sources
legitimately have different schemas, and a stale or mistyped allowlist entry should
not abort a run that is otherwise fine. Without recording it, though, a typo in an
allowlist entry would silently drop the intended column with zero trace — the
column the author meant to allow would be missing, and nothing would explain why.
Recording the unmatched entry turns a silent, confusing failure into a visible,
explainable one.

## Interaction with `suppress_rare`

`_resolve_quasi_id_field_names` (Phase 1, unchanged in shape) already filters
configured `quasi_id_rules` on `suppressed_columns` — a quasi-identifier rule
pointing at a field that ended up suppressed (for any reason) is skipped rather than
aborting the run. Because allowlisting a field out routes through the exact same
`suppressed_columns` list, this interaction falls out of the existing mechanism with
no additional code: allowlisting a configured quasi-identifier out weakens the
k-anonymity grouping (fewer quasi-identifiers than configured) and surfaces as an
entry in `suppress_rare_skipped_rules`, exactly as if the field had been suppressed
for a data-quality reason. This is correct behavior, but it was deliberately *not*
left to be discovered later — it is asserted directly by
`tests/unit/test_orchestrator.py::
test_allowlisting_out_a_quasi_id_weakens_suppress_rare_grouping_and_is_recorded`.

## Alternatives considered

- **A separate `DroppedByAllowlist` bookkeeping structure**, independent of
  `columns_suppressed`: rejected — would require every downstream consumer of "what
  didn't make it to output" (the CLI report, any future validation/gate logic) to
  check two lists instead of one, for no benefit; the labelled-subset approach gives
  the detail without the duplication.
- **Fatal on an unmatched allowlist entry**: rejected — would make a stale
  allowlist entry (a field renamed or removed upstream) an outage instead of a
  visible, non-blocking signal, inconsistent with how `suppress_rare_skipped_rules`
  already treats the analogous case.
- **Declaring the allowlist against raw (pre-alias) source column names**: rejected
  — would force every consumer of `output_allowlist` to also know the source's raw
  naming convention, defeating the purpose of `column_aliases.yaml` normalising that
  away before classification.

## Consequences

- `RunManifest` gains `columns_dropped_by_allowlist: list[str] = []` and
  `allowlist_entries_unmatched: list[str] = []`, both defaulting to empty so no
  existing manifest-shaped test (beyond the pipeline-version bump — see ADR 0016)
  needs to know about allowlisting unless it's configured.
- The invariant `set(columns_dropped_by_allowlist) ⊆ set(columns_suppressed)` always
  holds by construction (the allowlist path always also appends to
  `columns_suppressed`) and is asserted directly in
  `tests/unit/test_orchestrator.py`.
- `cli.py`'s `run` command prints both new lists when non-empty, following the
  existing `columns_suppressed`/`suppress_rare_skipped_rules` display pattern.
