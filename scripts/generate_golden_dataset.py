"""Generates the golden datasets used by every phase's tests.

Seed is fixed at GOLDEN_DATASET_SEED (42) so output is reproducible byte
for byte across runs (CLAUDE.md section 4: no unseeded randomness). All
data is synthetic, generated here, never a real extract (CLAUDE.md rule 2).

Design decision -- every column is string/int/float/bool, never a native
date/datetime dtype: Polars' CSV reader does NOT infer date-like strings as
Date by default (verified: a "1990-01-01" column round-trips through
scan_csv as String, not Date), while a Parquet file written from a native
pl.Date column preserves Date. If date_of_birth were stored as a real date
in the source DataFrame, the CSV and Parquet golden fixtures would report
different dtypes for the same logical column, and the golden test
(tests/golden/test_golden_classification.py) uses ONE shared expected-
classifications file for both formats. Keeping every column string/int/
float/bool keeps dtype identical across both formats -- which also matches
realistic raw source data, where dates are very often stored as text.
Nothing in Phase 0 classification depends on dtype anyway (matching is
field-name-driven); a real Date dtype is a Phase 1+ concern once transforms
need to parse values.

Run standalone: `python scripts/generate_golden_dataset.py`
Writes:
  tests/fixtures/golden_insurance.csv
  tests/fixtures/golden_insurance.parquet
  tests/fixtures/golden_hr.csv
  tests/fixtures/golden_healthcare.csv
  tests/fixtures/golden_tokenisation_demo.csv
"""

from __future__ import annotations

import random
from pathlib import Path

import polars as pl

GOLDEN_DATASET_SEED = 42

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

_FIRST_NAMES = [
    "Ada",
    "Grace",
    "Alan",
    "Barbara",
    "Tim",
    "Margaret",
    "John",
    "Katherine",
    "Edsger",
    "Radia",
    "Donald",
    "Frances",
]
_LAST_NAMES = [
    "Lovelace",
    "Hopper",
    "Turing",
    "Liskov",
    "Berners-Lee",
    "Hamilton",
    "McCarthy",
    "Johnson",
    "Dijkstra",
    "Perlman",
    "Knuth",
    "Allen",
]
_GENDERS = ["female", "male", "non-binary"]
_OCCUPATIONS = [
    "Engineer",
    "Actuary",
    "Underwriter",
    "Analyst",
    "Claims Adjuster",
    "Broker",
    "Manager",
    "Consultant",
]
_CURRENCIES = ["GBP", "USD", "EUR"]
_POSTCODE_AREAS = ["SW1A", "EC1A", "W1A", "M1", "B1", "LS1", "G1", "EH1"]
_DEPARTMENTS = ["Engineering", "Finance", "Sales", "Operations", "Legal", "HR"]
_BLOOD_TYPES = ["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"]
_HEALTH_INSURANCE_PROVIDERS = ["Cigna", "Aetna", "BlueCross", "UnitedHealth", "Humana"]
_DIAGNOSES = ["Hypertension", "Type 2 Diabetes", "Anxiety", "Asthma", "Migraine"]
_MEDICATIONS = ["Metformin", "Lisinopril", "Albuterol", "Sertraline", "None"]

# --- Free-text note rendering (PHASE_4_PLAN.md section 5) -- shared by
# insurance's adjuster_notes and HR's notes columns. Deliberately mirrors
# scripts/generate_redaction_corpus.py's template+placeholder pattern
# (harder cases named there: initials, possessives, IDs adjacent to
# punctuation, a name that collides with a place name) -- but this data
# has NO ground-truth spans, unlike that labelled corpus: these columns
# only exercise the pipeline end to end (classify -> redact -> gate ->
# write), they are never used to measure recall (that stays the labelled
# corpus's job alone, per section 6.1's "test asset, never a runtime
# artefact" rule).
_NOTE_FIRST_NAMES = ["Sarah", "Marcus", "Priya", "James", "Fatima", "Elena"]
_NOTE_LAST_NAMES = ["Chen", "Webb", "Patel", "O'Brien", "Al-Rashid", "Vasquez"]
"""Deliberately DISJOINT from _FIRST_NAMES/_LAST_NAMES above (a real
regression, found and fixed empirically): the release guarantee scan
(tests/integration/test_leakage.py) checks that first_name/last_name's
OWN raw values never leak anywhere in the output, including inside a
redacted free-text column. redact_free_text's NER pass has real,
expected <100% recall (governed by validation.min_redaction_recall, not
by a zero-tolerance leakage scan) -- so drawing note-embedded {person}
values from the SAME pool as the first_name/last_name columns meant
some rows were STATISTICALLY GUARANTEED to leak an exact raw value the
release guarantee scan checks for, the moment NER missed that
particular name in that particular sentence. A disjoint pool means an
imperfectly-redacted note-embedded name can never collide with the
exact value another column's own (reliable, deterministic)
pseudonymisation is separately protecting -- the redaction-quality scan
(tests/integration/test_redaction_quality.py) is where <100% NER recall
belongs, not this one."""
_NOTE_ORGANIZATIONS = [
    "Meridian Health",
    "Kingsley and Co",
    "Northstar Assurance",
    "Blackwood Partners",
]
_NOTE_LOCATIONS = ["Manchester", "Bristol", "Leeds", "Sydney"]
""""Sydney" is deliberately included -- also a common given name, the
"name that collides with a place name" harder case section 5 names,
exercised here as a LOCATION so a reader can see NER's LOCATION
recognizer is being tested against an ambiguous token, not just an
unambiguous one."""
_NOTE_PHONES = ["020 7946 0958", "+44 161 496 0122", "07700 900123"]
_NOTE_EMAILS = ["a.reviewer@example.com", "claims.desk@example.org", "adjuster@example.net"]
"""RFC 2606-reserved example.{com,org,net} -- see scripts/
generate_redaction_corpus.py's _EMAILS docstring for why .test/.invalid
must never be used here: Presidio's EmailRecognizer silently produces
zero matches for either, which would make an "enriched" note column
LESS exercised than before, invisibly."""

_ADJUSTER_NOTE_TEMPLATES = [
    "Claim reviewed, no issues found.",
    "Awaiting further documentation from {person}.",
    "Escalated to senior adjuster; caller ({initials}) referred the case to {org} for "
    "secondary review.",
    "Settlement approved at standard rate for {person}.",
    "Follow-up call scheduled for next week with {person}.",
    "{person} called to report a delayed claim on behalf of {org}.",
    "{person}'s policy was flagged for manual review after the {org} audit.",
    "{person} confirmed the address in {location}. Reach them at {phone} or {email}.",
    "A callback was scheduled at {phone} while {person} was travelling through {location}.",
    "Policy {policy_number}, flagged by {org} for review. Ref claim {claim_id}.",
    "{person} disputed the charge on policy {policy_number}; escalated to {org}.",
]
"""One placeholder-free entry ("Claim reviewed...") is kept so a
no-entity note remains possible, matching the labelled corpus's own
no_entities template. The two ID-bearing templates place a real punc-
tuation character immediately after the ID (a comma, a semicolon) --
"IDs adjacent to punctuation" from section 5 -- and embed THIS row's own
policy_number/claim_id, so the same value appears both in its own column
and inline in free text, a realistic and slightly harder case than an
unrelated random ID would be."""

_HR_NOTE_TEMPLATES = [
    "No action required this cycle.",
    "{person} requested a review of their leave balance.",
    "{person}'s onboarding was completed by {org}.",
    "Contact {person} at {email} or {phone} regarding the transfer.",
    "{person}'s manager escalated the request to {org}.",
    "Caller ({initials}) followed up on the request from {location}.",
    "Employee {employee_id}, flagged for the {org} review; case owner {person}.",
]
"""Same rendering mechanism as insurance's adjuster_notes, HR-flavoured
templates. {employee_id} plays the same "ID adjacent to punctuation"
role policy_number/claim_id play above."""


def _render_note(rng: random.Random, template: str, *, structured_ids: dict[str, str]) -> str:
    """structured_ids: this row's OWN identifier value(s) (policy_number/
    claim_id for insurance, employee_id for HR), keyed by the format-
    string field name the calling pack's templates reference. Every
    other placeholder is computed unconditionally, even for templates
    that don't use it -- str.format ignores unused kwargs, and drawing a
    fixed number of rng values per note keeps generation simple and
    still fully deterministic (CLAUDE.md section 4)."""
    first = rng.choice(_NOTE_FIRST_NAMES)
    last = rng.choice(_NOTE_LAST_NAMES)
    values: dict[str, str] = {
        "person": f"{first} {last}",
        "initials": f"{first[0]}. {last}",
        "org": rng.choice(_NOTE_ORGANIZATIONS),
        "location": rng.choice(_NOTE_LOCATIONS),
        "phone": rng.choice(_NOTE_PHONES),
        "email": rng.choice(_NOTE_EMAILS),
        **structured_ids,
    }
    return template.format(**values)


def _random_date(rng: random.Random, start_year: int, end_year: int) -> str:
    year = rng.randint(start_year, end_year)
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)  # avoid month-length edge cases; not the point of this fixture
    return f"{year:04d}-{month:02d}-{day:02d}"


def _random_postcode(rng: random.Random) -> str:
    area = rng.choice(_POSTCODE_AREAS)
    district = rng.randint(1, 9)
    unit = rng.choice("ABCDEFGHJ") + rng.choice("ABCDEFGHJ")
    return f"{area} {district}{unit}"


def generate_insurance_dataset(
    rng: random.Random, notes_rng: random.Random, n_rows: int = 600
) -> pl.DataFrame:
    """Coverage-driven column set -- see domains/insurance/taxonomy.yaml.

    Exercises every match_type (exact/substring/regex), case-insensitive
    matching and cross-tier precedence (the "Email" column, mixed-case,
    matches both email_exact [exact] and mail_substring [substring] --
    email_exact must win), a genuine unmatched column
    (internal_flag_x9 -> UNCLASSIFIED), and all six Category values.

    n_rows=600, not 100: PHASE_3_PLAN.md decision 6 requires measuring
    real k-anonymity risk over (age_band x postcode_district) -- 8 fixed
    postcode areas (_POSTCODE_AREAS) x ~12 five-year age bands is up to
    96 distinct combinations. At 100 rows the largest such group is only
    4 (verified: k=5 suppresses literally every row, a degenerate empty
    output that would silently PASS as "nothing to measure" instead of
    demonstrating real suppression). 600 rows leaves ~86% of rows
    surviving k=5 after suppress_rare -- genuine, illustrative
    suppression, not a fully degenerate one. See docs/adr/0017's sibling
    note in domains/insurance/policy.yaml.

    `notes_rng` is a SEPARATE rng from `rng`, used only for
    adjuster_notes' free-text rendering (PHASE_4_PLAN.md section 5) --
    the exact within-pack version of the cross-pack RNG-sharing bug
    documented in main() below. adjuster_notes' rendering now draws
    several rng values per row (name, org, location, phone, email)
    instead of the original one-draw-per-row rng.choice(_NOTE_TEMPLATES);
    drawing those from `rng` would shift every column generated AFTER it
    to different values than before, changing dob_exact/postcode_exact's
    actual data and, with it, suppress_rare's k-anonymity grouping and
    the composite score -- exactly what PHASE_4_PLAN.md section 0.3
    requires NOT to happen for HR, and there is no principled reason
    insurance's non-free-text columns should be allowed to drift either.
    A fully separate rng stream means adjuster_notes' TEXT is new while
    every other column's VALUES stay byte-identical to their pre-Phase-4
    generation.
    """
    policy_numbers = [f"POL-{rng.randint(100000, 999999)}" for _ in range(n_rows)]
    claim_ids = [f"CLM-{rng.randint(100000, 999999)}" for _ in range(n_rows)]
    rows = {
        "row_id": list(range(n_rows)),
        "policy_number": policy_numbers,
        "claim_id": claim_ids,
        "first_name": [rng.choice(_FIRST_NAMES) for _ in range(n_rows)],
        "last_name": [rng.choice(_LAST_NAMES) for _ in range(n_rows)],
        # Mixed-case header, deliberately: proves case-insensitive matching
        # AND (since it also matches the looser mail_substring rule) that
        # exact-tier precedence wins over substring-tier for a real field.
        "Email": [f"user{rng.randint(1000, 9999)}@example.test" for _ in range(n_rows)],
        "phone_number": [f"+44 7{rng.randint(100000000, 999999999)}" for _ in range(n_rows)],
        "date_of_birth": [_random_date(rng, 1950, 2005) for _ in range(n_rows)],
        "postcode": [_random_postcode(rng) for _ in range(n_rows)],
        "gender": [rng.choice(_GENDERS) for _ in range(n_rows)],
        "occupation": [rng.choice(_OCCUPATIONS) for _ in range(n_rows)],
        "salary": [round(rng.uniform(25000, 120000), 2) for _ in range(n_rows)],
        "premium": [round(rng.uniform(200, 5000), 2) for _ in range(n_rows)],
        "adjuster_notes": [
            _render_note(
                notes_rng,
                notes_rng.choice(_ADJUSTER_NOTE_TEMPLATES),
                structured_ids={"policy_number": policy_numbers[i], "claim_id": claim_ids[i]},
            )
            for i in range(n_rows)
        ],
        "currency_code": [rng.choice(_CURRENCIES) for _ in range(n_rows)],
        # Deliberately nonsense name: must not match any insurance taxonomy
        # rule, to exercise the UNCLASSIFIED / fail-closed path end to end.
        "internal_flag_x9": [rng.choice(["A", "B", "C"]) for _ in range(n_rows)],
    }
    return pl.DataFrame(rows)


def generate_hr_dataset(
    rng: random.Random, notes_rng: random.Random, n_rows: int = 24
) -> pl.DataFrame:
    """Deliberately small -- proves the SAME classifier handles a different
    vocabulary, not full behavior coverage on its own (insurance already
    covers that). See domains/hr/taxonomy.yaml.

    `notes` (PHASE_4_PLAN.md section 5, decision 2): HR's free-text
    column, routed to redact_free_text in domains/hr/policy.yaml -- HR
    was chosen over healthcare specifically because HR approves at the
    gate, exercising the full redact -> gate -> write -> post-write scan
    path decision 3 requires (healthcare blocks regardless, so nothing it
    releases is ever checked by the release guarantee scan).

    `notes_rng` is separate from `rng` for the same reason
    generate_insurance_dataset's docstring gives: rendering a note now
    draws several rng values per row, and doing that on the shared `rng`
    would shift date_of_birth/salary/department's actual values, moving
    HR's k-anonymity grouping and composite score -- which section 0.3
    explicitly requires NOT to happen.
    """
    employee_ids = [f"EMP-{rng.randint(10000, 99999)}" for _ in range(n_rows)]
    notes = [
        _render_note(
            notes_rng,
            notes_rng.choice(_HR_NOTE_TEMPLATES),
            structured_ids={"employee_id": employee_ids[i]},
        )
        for i in range(n_rows)
    ]
    rows = {
        "employee_id": employee_ids,
        "date_of_birth": [_random_date(rng, 1960, 2003) for _ in range(n_rows)],
        "salary": [round(rng.uniform(30000, 150000), 2) for _ in range(n_rows)],
        "department": [rng.choice(_DEPARTMENTS) for _ in range(n_rows)],
        "notes": notes,
    }
    return pl.DataFrame(rows)


def generate_healthcare_dataset(rng: random.Random, n_rows: int = 100) -> pl.DataFrame:
    """Synthetic healthcare rows. Column list matches
    domains/healthcare/taxonomy.yaml."""
    rows = {
        "patient_id": [f"PT-{rng.randint(100000, 999999)}" for _ in range(n_rows)],
        "first_name": [rng.choice(_FIRST_NAMES) for _ in range(n_rows)],
        "last_name": [rng.choice(_LAST_NAMES) for _ in range(n_rows)],
        "email": [f"user{rng.randint(1000, 9999)}@example.test" for _ in range(n_rows)],
        "phone": [f"+1 555{rng.randint(1000000, 9999999)}" for _ in range(n_rows)],
        "dob": [_random_date(rng, 1950, 2005) for _ in range(n_rows)],
        "gender": [rng.choice(_GENDERS) for _ in range(n_rows)],
        "blood_type": [rng.choice(_BLOOD_TYPES) for _ in range(n_rows)],
        "insurance_provider": [rng.choice(_HEALTH_INSURANCE_PROVIDERS) for _ in range(n_rows)],
        "policy_number": [f"POL-{rng.randint(100000, 999999)}" for _ in range(n_rows)],
        "last_visit": [_random_date(rng, 2024, 2026) for _ in range(n_rows)],
        "diagnosis": [rng.choice(_DIAGNOSES) for _ in range(n_rows)],
        "medication": [rng.choice(_MEDICATIONS) for _ in range(n_rows)],
        "latitude": [round(rng.uniform(-90, 90), 4) for _ in range(n_rows)],
        "longitude": [round(rng.uniform(-180, 180), 4) for _ in range(n_rows)],
    }
    return pl.DataFrame(rows)


_COUNTRIES = ["GB", "US", "DE", "FR", "IE", "CA", "AU"]


def generate_tokenisation_demo_dataset(rng: random.Random, n_rows: int = 20) -> pl.DataFrame:
    """Phase 5's golden tokenisation pack (docs/adr/0029) -- deliberately
    small, same reasoning as generate_hr_dataset's docstring: this pack's
    job is proving reversible_encrypt/subject_id_field work end to end
    through a real run_pipeline() call, not covering every field-type
    combination (insurance/hr/healthcare already do that for every OTHER
    action). See domains/tokenisation_demo/taxonomy.yaml.

    `subject_id` is intentionally NOT unique-per-row in the same way
    policy_number/employee_id are elsewhere: a handful of ids repeat
    (multiple rows per subject) specifically to exercise subject-grouped
    batching (docs/adr/0027) through a real pipeline run, the same shape
    transforms/tokenize.py's own unit tests already cover in isolation.
    """
    subject_ids = [f"SUBJ-{rng.randint(100000, 100000 + n_rows // 2)}" for _ in range(n_rows)]
    rows = {
        "subject_id": subject_ids,
        "ssn": [
            f"{rng.randint(100, 999)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
            for _ in range(n_rows)
        ],
        "dob": [_random_date(rng, 1960, 2005) for _ in range(n_rows)],
        "country": [rng.choice(_COUNTRIES) for _ in range(n_rows)],
    }
    return pl.DataFrame(rows)


def main() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    # Each pack gets its OWN independently-seeded rng, not one shared
    # sequentially across all three -- a shared instance means changing
    # one pack's row count (or adding a column) shifts every LATER pack's
    # generated values too, even though nothing about that pack changed.
    # Verified the hard way: growing insurance from 100 to 600 rows
    # (PHASE_3_PLAN.md decision 6) silently regenerated hr's 24 rows with
    # a worse date-of-birth distribution, collapsing hr's own golden run
    # to 0 output rows -- a real regression in an unrelated pack, from an
    # unrelated change. Distinct seeds isolate each pack's generation
    # completely; GOLDEN_DATASET_SEED itself is unchanged, so this is
    # still fully deterministic (CLAUDE.md section 4).
    insurance_rng = random.Random(GOLDEN_DATASET_SEED)
    hr_rng = random.Random(GOLDEN_DATASET_SEED + 1)
    healthcare_rng = random.Random(GOLDEN_DATASET_SEED + 2)
    # Phase 4: separate again, same reasoning, one level finer -- see
    # generate_insurance_dataset's and generate_hr_dataset's docstrings.
    # +10/+11 rather than +3/+4: leaves room for a fourth PACK rng
    # (+3) before these ever collide, and the offset gap itself signals
    # "these are a different KIND of stream" (notes, not a pack) to a
    # future reader scanning seed values.
    insurance_notes_rng = random.Random(GOLDEN_DATASET_SEED + 10)
    hr_notes_rng = random.Random(GOLDEN_DATASET_SEED + 11)
    # Phase 5: a fourth PACK rng, +3 -- the gap +10/+11 above already left
    # room for exactly this.
    tokenisation_demo_rng = random.Random(GOLDEN_DATASET_SEED + 3)

    insurance_df = generate_insurance_dataset(insurance_rng, insurance_notes_rng)
    insurance_csv = FIXTURES_DIR / "golden_insurance.csv"
    insurance_parquet = FIXTURES_DIR / "golden_insurance.parquet"
    insurance_df.write_csv(insurance_csv)
    insurance_df.write_parquet(insurance_parquet)
    print(f"wrote {insurance_csv} ({insurance_df.height} rows, {insurance_df.width} cols)")
    print(f"wrote {insurance_parquet} ({insurance_df.height} rows, {insurance_df.width} cols)")

    hr_df = generate_hr_dataset(hr_rng, hr_notes_rng)
    hr_csv = FIXTURES_DIR / "golden_hr.csv"
    hr_df.write_csv(hr_csv)
    print(f"wrote {hr_csv} ({hr_df.height} rows, {hr_df.width} cols)")

    healthcare_df = generate_healthcare_dataset(healthcare_rng)
    healthcare_csv = FIXTURES_DIR / "golden_healthcare.csv"
    healthcare_df.write_csv(healthcare_csv)
    print(f"wrote {healthcare_csv} ({healthcare_df.height} rows, {healthcare_df.width} cols)")

    tokenisation_demo_df = generate_tokenisation_demo_dataset(tokenisation_demo_rng)
    tokenisation_demo_csv = FIXTURES_DIR / "golden_tokenisation_demo.csv"
    tokenisation_demo_df.write_csv(tokenisation_demo_csv)
    print(
        f"wrote {tokenisation_demo_csv} "
        f"({tokenisation_demo_df.height} rows, {tokenisation_demo_df.width} cols)"
    )

    # Sanity self-check: the generator's own column set must match what the
    # committed ground-truth fixture (tests/golden/expected_classifications_*)
    # expects. This is defense in depth -- the test suite's actual source of
    # truth is the YAML file, not this script -- so a drift here is caught
    # immediately rather than silently passing a stale golden test.
    expected_insurance_columns = {
        "row_id",
        "policy_number",
        "claim_id",
        "first_name",
        "last_name",
        "Email",
        "phone_number",
        "date_of_birth",
        "postcode",
        "gender",
        "occupation",
        "salary",
        "premium",
        "adjuster_notes",
        "currency_code",
        "internal_flag_x9",
    }
    assert (
        set(insurance_df.columns) == expected_insurance_columns
    ), f"insurance golden dataset columns drifted: {set(insurance_df.columns)}"
    expected_hr_columns = {"employee_id", "date_of_birth", "salary", "department", "notes"}
    assert (
        set(hr_df.columns) == expected_hr_columns
    ), f"hr golden dataset columns drifted: {set(hr_df.columns)}"
    expected_healthcare_columns = {
        "patient_id",
        "first_name",
        "last_name",
        "email",
        "phone",
        "dob",
        "gender",
        "blood_type",
        "insurance_provider",
        "policy_number",
        "last_visit",
        "diagnosis",
        "medication",
        "latitude",
        "longitude",
    }
    assert (
        set(healthcare_df.columns) == expected_healthcare_columns
    ), f"healthcare golden dataset columns drifted: {set(healthcare_df.columns)}"
    expected_tokenisation_demo_columns = {"subject_id", "ssn", "dob", "country"}
    assert (
        set(tokenisation_demo_df.columns) == expected_tokenisation_demo_columns
    ), f"tokenisation_demo golden dataset columns drifted: {set(tokenisation_demo_df.columns)}"
    print("sanity self-check passed: generated columns match expected sets")


if __name__ == "__main__":
    main()
