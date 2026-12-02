# 0011 — Structured-code formats live in `domains/_base/identifiers.yaml`; levels are named, not integers

## Context

The first draft of `generalise_structured_code` took an inline
`format_spec` per taxonomy rule (a Pydantic object embedded directly in
`transform_config.yaml`) with an integer `level: int` selecting a
truncation depth. The updated `CLAUDE.md` and `PHASE_BRIEFS.md` were
explicit and detailed enough to require a different design:

- **The format must be declared, never inferred.** A column named
  `zip_code` might hold UK postal codes in a UK-sourced dataset — the name
  is a convention, not a format guarantee. Sniffing the format from data
  is non-deterministic across runs and would silently split a mixed column
  into two behaviours.
- **Truncation levels must be named per format, never a character count or
  an arbitrary integer.** `"90210"[:2]` is `"90"`, a meaningless fragment;
  the real US level is ZIP3, `"902"`. An integer `level: 1` doesn't carry
  that meaning and doesn't generalise across formats (UK "district" and US
  "zip3" are not "the same level number").
- Formats like UK postal codes, US ZIP codes, and Indian PIN codes are not
  insurance- or HR-specific — they're general, reusable structured-code
  definitions.

## Decision

Structured-code format specs live in a new, domain-agnostic
`domains/_base/identifiers.yaml`, loaded by `transforms/identifiers.py`
(mirroring `classify/taxonomy.py`'s loading pattern). Each format declares:

- `pattern` — validates the whole (normalised) value; a value that doesn't
  fullmatch it is quarantined, never sliced.
- `normalise` — `{upper, collapse_whitespace}`, applied **before**
  validation, so `"sw1a1aa"` and `"SW1A 1AA"` both work.
- `levels` — a `dict[str, str]` of **named** levels, each a prefix-capturing
  regex with exactly one capture group (`district: '^([A-Z]{1,2}[0-9]
  [A-Z0-9]?)'`), not an integer index.

`transform_config.yaml` references a format and level **by name**:
`{action: generalise_structured_code, config: {format: uk_postcode, level:
district}}`. The orchestrator resolves `"uk_postcode"` against the loaded
`IdentifiersConfig` and injects the actual `StructuredCodeFormat` object
into the transform's runtime config — the same uniform-injection pattern
used for `reference_date` (`docs/adr/0008`).

Verified line-for-line against `TRANSFORM_COVERAGE.md`'s worked examples
for all three formats (`uk_postcode`, `us_zip`, `in_pin`), including the
case-normalisation example (`'sw1a1aa'` and `'SW1A 1AA'` both produce
`'SW1A'` at the `district` level) and the malformed-value quarantine
example.

## Explicitly out of scope for Phase 1

Two capabilities the updated `PHASE_BRIEFS.md` describes but qualifies as
conditional ("if a discriminator is configured", "where such a rule
applies") are not built:

- **Mixed-format-column discriminators** (`format_from: country_code` plus
  a code → format map, for a column that holds more than one country's
  postal codes). Neither golden dataset needs this.
- **Regulator-mandated suppression thresholds** (e.g. HIPAA Safe Harbor's
  rule that a US ZIP3 area must exceed 20,000 population or be zeroed).
  Out of scope for the UK-focused insurance/HR demo; the schema doesn't
  block adding it later as a per-format restricted-list concept with its
  source and version recorded in the manifest, as the brief describes.

## Alternatives considered

- **Inline `format_spec` per rule** (the original draft): rejected — ties
  a reusable, domain-agnostic format definition to one taxonomy rule in
  one domain pack, and used an integer level index the updated docs
  explicitly reject.
- **A single fullmatch pattern with multiple named regex groups**
  (`extract_groups`), selecting which groups survive per level: considered
  (it was the original draft's mechanism) but rejected in favor of
  independent per-level prefix regexes — the `identifiers.yaml` spec in
  the updated `PHASE_BRIEFS.md` defines levels this way explicitly, and
  independent prefix patterns are simpler to reason about per level than
  tracking which named groups compose which level.

## Consequences

- Adding a fourth structured-code format (e.g. Canadian FSA, mentioned in
  the updated `CLAUDE.md`'s prose) is a `domains/_base/identifiers.yaml`
  edit — no code change, matching the domain-agnosticism goal for formats
  the same way `classify/`'s taxonomy files do for categories.
- `generalise_structured_code`'s `level` parameter (a named level within
  one format) and `transform_config.yaml`'s ladder `levels` (§0008, an
  ordered list of `{action, config}` rungs) are two different concepts
  that happen to share the word "level." They're named distinctly in code
  and docs to avoid confusion: one is *which named truncation depth within
  a structured-code format*, the other is *which rung of the
  action-selection ladder*.
