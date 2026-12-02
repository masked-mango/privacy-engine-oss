# 0010 — `generalise_date`: string output always, the ISO week-year fix, fiscal quarters out of scope

## Context

`generalise_date` needed a decision on its output representation (a typed
period vs. a formatted string) and had to handle a specific, verified
correctness trap in ISO week numbering.

## Decision — output type: formatted string (`pl.Utf8`), always

Every granularity (`day`, `week`, `month`, `quarter`, `year`) produces a
plain string (`"2026-07-15"`, `"2026-W29"`, `"2026-07"`, `"2026-Q3"`,
`"2026"`). Reasons:

- CSV cannot natively carry a typed period at all — a string is the only
  representation portable across both required sinks (Parquet and CSV).
- The five granularities produce structurally different shapes; a single
  typed column spanning all five would still need to be string-like (or a
  tagged union) to represent that, which buys nothing over a plain string.
- Nothing downstream in Phase 1 needs a typed date — grouping for
  `suppress_rare` and writing to a sink both work fine on strings.
- Keeping the dtype stable across a granularity *config* change matters:
  swapping `month` for `quarter` in `transform_config.yaml` must not
  change the output column's dtype, only its content.

## Decision — the ISO week-year trap

The ISO week-numbering year is not the calendar year at year boundaries:
`2026-12-31` and `2027-01-01` both fall in ISO week `2026-W53`. A naive
`f"{d.year}-W{d.isocalendar().week}"` produces `2027-W53` for 1 January
2027 — a week that does not exist, sorts wrongly, and groups wrongly.
`_iso_week_label()` uses `d.isocalendar().year` (not `d.year`) for the year
part, verified against `TRANSFORM_COVERAGE.md`'s explicit worked example of
this exact case; both dates are asserted to produce the identical label in
`tests/unit/test_generalise_date.py`.

## Decision — no `reference_date` parameter, and fiscal quarters out of scope

`generalise_date`'s semantics don't depend on "now" — `2026-07-15` is in
Q3 2026 regardless of when the pipeline runs (`CLAUDE.md` section 4) — so
unlike `generalise_age`, it takes no `reference_date` and the codebase's
only non-test call to the system clock stays in `cli.py`'s `run` command.

Fiscal quarters (a configurable fiscal-year start, as opposed to calendar
quarters) are explicitly out of scope for Phase 1: neither domain pack
needs them, and none of the required test cases exercise them. Not even a
stub config key was added — a half-built fiscal-quarter option would be
worse than no option, since it would look supported without being tested.

## Alternatives considered

- **A typed `Period`-like output** (e.g. a small dataclass or Polars
  struct): rejected for the CSV-portability and dtype-stability reasons
  above.
- **`f"{d.year}-W{week}"` without the ISO-year fix**: this is the exact
  defect `CLAUDE.md` and `TRANSFORM_COVERAGE.md` call out by name — never
  seriously considered, included here only to record that the trap was
  known and deliberately avoided, not stumbled into.

## Consequences

- Every `generalise_date` test case in `TRANSFORM_COVERAGE.md`'s worked
  table is reproduced verbatim in
  `tests/unit/test_generalise_date.py::test_matches_verified_reference_
  output`, including the week-trap pair, the leap-day case, and a
  pre-epoch date (proving `valid_range` is unset by default and a
  pre-epoch date is not quarantined).
- If a future domain pack genuinely needs fiscal quarters, that is a new
  config key on `generalise_date` (a fiscal-year-start month) and a new
  ADR — not a silent default change to what "quarter" means.
