# 0002 — Exception hierarchy: systemic vs. value-level, from Phase 0

## Context

CLAUDE.md rule 5 draws a hard line between two kinds of transformation
failure: a *value-level* failure (one input is malformed — quarantine that
value, count it, keep running) and a *systemic* failure (the engine itself
cannot operate — abort the run, write no output). Phase 0 has no transforms
or validators yet, so nothing produces a real value-level failure. The
question is whether the exception hierarchy should anticipate that split now,
or be added when Phase 1 actually needs it.

## Decision

Build both branches now, rooted at a single `PrivacyEngineError`:

- `SystemicError` (and `ConfigurationError`, `TaxonomyError`, `SourceError`)
  — the only branch Phase 0 actually raises.
- `ValueLevelError` (and a reserved, currently-unused
  `ClassificationAmbiguousError`) — not raised anywhere in Phase 0; exists so
  Phase 1 (transforms) and Phase 3 (validate) inherit a stable base rather
  than introducing a new hierarchy branch, and any existing `except
  PrivacyEngineError` / `except SystemicError` call sites, later.

`TaxonomyError` deliberately covers *both* a load-time taxonomy defect
(malformed YAML, duplicate rule ids) and a classify-time ambiguous match
against a real field (see ADR 0003) — both mean the taxonomy cannot be
trusted to answer the question it was asked, so both are systemic.

## Alternatives considered

- **Only build `PrivacyEngineError` + `ConfigurationError`/`TaxonomyError`/
  `SourceError` now, add `ValueLevelError` in Phase 1**: rejected. The cost of
  stubbing an unused branch today is a few empty subclasses with docstrings;
  the cost of restructuring the hierarchy under Phase 1 time pressure — once
  real code already catches `SystemicError` in specific places — is higher
  and risks a breaking change to error-handling call sites written against
  the Phase 0 shape.
- **A single flat `PrivacyEngineError` with no systemic/value-level split,
  distinguished only by a string field**: rejected — this pushes the
  fail-closed-vs-quarantine decision into string comparisons at every call
  site instead of the type system, and directly contradicts CLAUDE.md rule 5,
  which treats the distinction as structural, not incidental.

## Consequences

- Phase 0's tests for `ValueLevelError`/`ClassificationAmbiguousError` are
  limited to "the class exists, is importable, has the right base, and
  constructs with the documented shape" — not "a real code path raises it,"
  because none does yet. This is intentionally honest test coverage, not a
  gap: asserting behavior that doesn't exist yet would be dishonest.
- When Phase 1 adds the first real value-level failure (a malformed date, an
  out-of-range amount), it subclasses `ValueLevelError` and the orchestrator's
  quarantine-and-continue logic has a stable base to catch from day one —
  no hierarchy migration needed.
