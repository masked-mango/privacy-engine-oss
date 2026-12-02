# Phase 1 Transform Coverage — What We Can Anonymise Today

Which field types the six Phase 1 transforms handle, with worked examples.

Every example below is **real output** from a reference implementation run against
synthetic data with the fake key `b"test-key-not-a-secret"` and
`reference_date = 2026-08-09`. Nothing here is illustrative-only.

The rule that makes this list domain-agnostic: **a field is matched by taxonomy pattern,
not by name in code.** `employee_id`, `policy_number`, `patient_mrn` and `customer_ref`
are the same thing to the engine — a direct identifier — and all four are one YAML line.

---

## 1. `pseudonymise` — stable token, no reversal

**Handles:** any scalar identifier where you need records for the same subject to link
together, but must not know who the subject is.

| Domain | Example fields |
|---|---|
| Any | `customer_id`, `user_id`, `account_ref`, `email`, `username`, `device_id` |
| HR | `employee_id`, `staff_number`, `payroll_ref`, `manager_id` |
| Insurance | `policy_number`, `claim_id`, `policyholder_name`, `broker_ref` |
| Healthcare | `patient_id`, `mrn`, `nhs_number`, `episode_id` |
| Finance | `bank_account_number`, `iban`, `sort_code`, `customer_number` |

**Verified output:**

```
'Isha Nema'                ->  0884dd082d3fb403
'  isha nema  '            ->  0884dd082d3fb403     <- canonicalised: same token
'José García'              ->  3a8ab418464c8acf     <- NFKC, non-ASCII fine
'EMP-00417'                ->  35c993f56aa739ca
'EMP-00417'                ->  35c993f56aa739ca     <- stable across rows
'isha@example.com'         ->  beac354e90d911b9
'ISHA@example.com'         ->  beac354e90d911b9     <- casefolded
'GB29NWBK60161331926819'   ->  7170d74bd1f1a30d
None                       ->  None                 <- null preserved
```

Note the second and third lines: whitespace and case differences collapse to one token,
which is the §4 canonicalisation rule doing its job. Without it you would silently create
two identities for one person.

**Not for:** anything you need to compute on. A token supports equality and joins,
nothing else. Do not pseudonymise a value you then want to band, sort, or aggregate.

---

## 2. `generalise_age` — date of birth to age band

**Handles:** any date-of-birth-like field where age is the analytical need.

`date_of_birth`, `dob`, `birth_date`, `patient_dob`, `insured_dob`.

**Verified output** (`band_size=10`, `reference_date=2026-08-09`):

```
1991-03-14  ->  30-39
1978-11-30  ->  40-49
2001-06-01  ->  20-29
2030-01-01  ->  QUARANTINE     <- future DOB: data-quality signal, counted, not banded
```

Age is computed with calendar-correct whole years against the passed-in reference date —
never `now()`, never `days // 365`.

---

## 3. `generalise_numeric_band` — any scalar number to a range

**Handles:** every continuous numeric quasi-identifier. This is one function; salary,
premium and claim amount are three configurations of it.

| Domain | Example fields |
|---|---|
| HR | `salary`, `bonus`, `pension_contribution`, `fte_hours` |
| Insurance | `premium`, `claim_amount`, `sum_insured`, `excess`, `vehicle_value` |
| Healthcare | `bmi`, `dosage_mg`, `length_of_stay_days` |
| Finance | `loan_amount`, `credit_limit`, `balance`, `transaction_amount` |
| Any | `age` (already numeric), `tenure_months`, `household_size` |

**Verified output** (`breaks=[30000, 50000, 70000, 90000]`):

```
32000   ->  30000-49999
58000   ->  50000-69999
91500   ->  90000+
-500    ->  QUARANTINE     <- negative: quarantined, never banded into the lowest bucket
```

Bins are half-open `[lo, hi)`, so a value exactly on an edge lands in the upper band.
Labels are generated from the edges, never maintained as a parallel list.

---

## 4. `generalise_structured_code` — geography and coded identifiers

**Handles:** any code with meaningful internal structure, where a prefix is a real,
coarser thing.

`postcode`, `post_code`, `postal_code`, `zip`, `zip_code`, `pin_code`, `pincode`,
`eircode`, `fsa` — all one taxonomy pattern, all one function.

**Verified output:**

```
UK   'SW1A 1AA'    district         ->  SW1A
UK   'sw1a1aa'     district         ->  SW1A      <- normalised first
US   '90210-1234'  zip3             ->  902
IN   '400072'      sorting_district ->  400
UK   'NOTAPOST'    district         ->  QUARANTINE
```

Levels are **named per format**, never a character count — `"90210"[:2]` is `"90"`, which
is not a place. See `PHASE_BRIEFS.md` Phase 1 for the full format spec.

**Not for:** account numbers, card numbers, or national IDs. A prefix of those is still
sensitive and analytically useless — pseudonymise or remove instead.

---

## 5. `generalise_date` — any date to a coarser calendar unit

**Handles:** every date field that is not a date of birth.

| Domain | Example fields |
|---|---|
| HR | `joining_date`, `termination_date`, `review_date`, `absence_start` |
| Insurance | `policy_start`, `claim_date`, `incident_date`, `renewal_date` |
| Healthcare | `admission_date`, `discharge_date`, `test_date` |
| Finance | `transaction_date`, `loan_origination_date`, `default_date` |

**Verified output**, all five granularities on the same inputs:

```
              day           week        month     quarter    year
2024-07-15    2024-07-15    2024-W29    2024-07   2024-Q3    2024
2026-01-04    2026-01-04    2026-W01    2026-01   2026-Q1    2026
2026-12-31    2026-12-31    2026-W53    2026-12   2026-Q4    2026
2027-01-01    2027-01-01    2026-W53    2027-01   2027-Q1    2027
2025-03-31    2025-03-31    2025-W14    2025-03   2025-Q1    2025
```

Look at rows 3 and 4 in the `week` column: **2026-12-31 and 2027-01-01 both land in
2026-W53**, because the ISO week-numbering year is not the calendar year. The naive
`f"{d.year}-W{week}"` gives `2027-W53`, a week that does not exist. Verified, and this is
why the implementation uses `isocalendar().year`.

No `reference_date` — a date's calendar position does not depend on when the pipeline
runs.

---

## 6. `suppress_rare` — remove records in small groups

**Handles:** the whole row, not one field. Takes the already-generalised
quasi-identifiers and removes combinations appearing fewer than `k` times.

**Verified output** (`k=3`, quasi-IDs `age_band + district + salary_band`):

```
INPUT group sizes                                       OUTPUT
30-39 / SW1A / 50000-69999   ->  4 rows   kept          7 rows kept
40-49 / EC1A / 70000-89999   ->  3 rows   kept          2 rows suppressed
60-69 / SW1A / 90000+        ->  1 row    SUPPRESSED
20-29 / M1   / 30000-49999   ->  1 row    SUPPRESSED

manifest:
  k: 3
  quasi_ids: ['age_band', 'district', 'salary_band']
  groups_total: 4     groups_suppressed: 2
  rows_in: 9          rows_out: 7          rows_suppressed: 2
  violation_size_histogram: {1: 2}      # two size-1 violating groups
  smallest_violating_group_size: 1
```

Every suppression is counted and reported — §1.6. A run that drops rows silently is a
defect.

**Phase 3 note (`docs/adr/0017`):** the manifest never records *which* combination
violated — `violation_size_histogram` groups violations by size only
(group_size -> number of violating groups of that size), the same discipline Phase 3
applies to every risk-check result: counts and column names, never a group's actual
value combination.

---

## 7. `redact_free_text` — NER-based free-text redaction

**Handles:** the `free_text` category (§0's list below no longer applies to it — see
that section's note). NER (spaCy, via Presidio) for names/places/organisations, plus
optional pack-declared `PatternRecognizer`s (`domains/<pack>/recognizers.yaml`) for
structured domain identifiers a regex is exactly right for and NER is exactly wrong
for. Neither alone is redaction (CLAUDE.md §9's warning) — this transform runs both
passes together, always.

**Verified output** (insurance's pack recognizers, `threshold=0.4`):

```
INPUT:  Sarah Chen called to report a delayed claim on behalf of Meridian Health.
        Policy POL-483920, flagged for review.
OUTPUT: <PERSON> called to report a delayed claim on behalf of <ORGANIZATION>.
        Policy <POLICY_NUMBER>, flagged for review.
```

**Not a zero-miss guarantee — a measured, floored one.** Real NER recall is below
100% (§6.2's sweep measured ~0.95 overall on the labelled corpus at this threshold,
with real per-entity variance — e.g. `PHONE_NUMBER` recall falls to ~0.33 above
threshold 0.4). `policy/validator.py`'s `min_redaction_recall` startup check compares
the pack's declared floor(s) against a committed benchmark artifact
(`tests/fixtures/redaction_benchmarks.json`) and fails closed — `PolicyError` — before
any data is read if a configuration is unbenchmarked or under-recalling. Recall cannot
be measured at runtime (no ground truth in production text), which is exactly why the
committed artifact exists.

**Row-wise, the second and (per CLAUDE.md §5) last documented exception** to
expression-native transforms — `pl.Expr.map_batches()`, not `map_elements`: Presidio's
batch analysis genuinely needs a whole column's values at once. See CLAUDE.md §5 and
`docs/adr/0023` for the measured throughput.

**Two leakage scans, never conflated** (`docs/adr/0024`): a pre-gate
redaction-quality scan (does the transform remove what it detects, for every pack's
recognizer configuration, gate decision irrelevant) and a post-write release guarantee
scan (does anything planted survive to the written artefact, manifest, or logs —
approving packs only, since a blocked pack releases nothing to guarantee).

---

## Putting it together — one row, end to end

Real output, all transforms applied to a single synthetic HR record:

```
name           Isha Nema                 ->  0884dd082d3fb403      pseudonymise
employee_id    EMP-00417                 ->  35c993f56aa739ca      pseudonymise
email          isha@example.com          ->  beac354e90d911b9      pseudonymise
bank_account   GB29NWBK60161331926819    ->  7170d74bd1f1a30d      pseudonymise
date_of_birth  1991-03-14                ->  30-39                 generalise_age
postcode       SW1A 1AA                  ->  SW1A                  structured_code(district)
salary         58000                     ->  50000-69999           numeric_band
joined         2024-07-15                ->  2024-Q3               generalise_date(quarter)
```

Swap the taxonomy to the insurance pack and the same six functions handle
`policyholder_name`, `policy_number`, `insured_dob`, `risk_postcode`, `premium`,
`claim_date` — with **no code change**. That is the §2 test.

---

## What Phase 1 cannot handle — do not pretend otherwise

These need a decision before anything is written, not a transform. **Free text
(`adjuster_notes`, `case_notes`, `review_comments`) is no longer in this list** —
Phase 4 added §7's `redact_free_text`. A pack with no `recognizers.yaml`/policy rule
for a free-text field still fails closed to `suppress_column`, same as always; this
list is genuinely-unhandled field *shapes*, not "not yet configured."

**Nested or composite values.** `investment_portfolio`, an address blob, a JSON column.
The canonical model assumes one scalar per column. Someone must decide at ingestion
whether these flatten into columns, aggregate to a bandable total, or route to free-text
handling. The engine currently has no answer and would stringify them.

**One-to-many relations.** `loan_records`, claim lines, dependants. A person occupies
many rows, which changes what k-anonymity means. Field-level transforms do not cover it.

**Sequences.** `payment_history`, transaction streams, clickstreams. The *pattern*
identifies the person even after every value is generalised. Needs its own treatment;
banding amounts and coarsening dates is not sufficient and should not be presented as if
it were.

**Prohibited fields.** A CVV must not be stored at all under PCI-DSS, encrypted or
otherwise. This is not a transform target — it fails at **ingestion**, loudly, via
`Category.PROHIBITED` and `ProhibitedFieldError` (`docs/adr/0012`).

**Multi-category fields — now handled, Phase 2.** `payment_history`-shaped fields
(both a sensitive attribute and a quasi-identifier) were listed here as unsupported
through Phase 1, because the taxonomy assigned one category per field and YAML
ordering silently decided which. `Classification.categories: list[Category]`, the
`union_group` taxonomy marker, and most-restrictive-wins resolution in `policy/
resolver.py` now handle this — see `docs/adr/0013`. Demonstrated by the healthcare
pack's condition-field example, not by insurance or hr, which have no field needing
it.

**Special-category data — now handled, Phase 2.** GDPR Art. 9 data (health,
ethnicity, religion, sexual orientation, trade-union membership, biometrics,
genetics — the complete list is in `docs/adr/0014`). Every shipped pack's default
remains **suppress**, unchanged from Phase 1's answer; what Phase 2 adds is the
mechanism to retain such a field deliberately, under a structurally-required,
non-blank `Justification` (two-field Art. 6 + Art. 9 legal basis, enforced at
startup) — never a bare transform default. See `docs/adr/0014` for the full
`Justification` model and the special-category-reachability rules that decide where
it is required versus forbidden.
