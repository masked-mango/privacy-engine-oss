# Privacy Engine

An open-source, policy-driven privacy engineering tool for tabular data.

Reduce the re-identification risk in a tabular dataset before you share it, and get a
record of exactly what was done.

You describe your data in two YAML files. The engine classifies each column, transforms
it, measures the risk left in the result, and **refuses to write the output if the risk
is too high**.

> **Pseudonymised data is not anonymous.** It is still personal data under UK/EU GDPR.
> This tool helps you reduce and measure risk. It does not make you compliant with GDPR,
> India's DPDP Act or any other law.

| I want to | Go to |
|---|---|
| Try it | [Install](#install), then [First run](#first-run-five-minutes) |
| Know what the score and gate mean | [The risk gate](#the-risk-gate) |
| Run it safely | [Security considerations](#security-considerations) |
| Use my own data | [Tutorial](#tutorial-describe-your-own-data) |
| Understand the terms | [Concepts](#concepts) |
| Run it as a service | [Other ways to run it](#other-ways-to-run-it) |
| Fix a problem | [Troubleshooting](#troubleshooting) |

## How it works

```mermaid
flowchart TD
    A[Read data] --> B[Classify columns<br/><i>taxonomy</i>]
    B --> C[Transform<br/><i>policy</i>]
    C --> D[Suppress rare rows]
    D --> E[Measure risk]
    E --> F{Risk gate}
    F -->|approved| G[Data + manifest]
    F -->|held or blocked| H[Manifest only]
```

| You provide | What it says |
|---|---|
| `domains/<name>/taxonomy.yaml` | What each column **is** (identifier, quasi-identifier, ...) |
| `domains/<name>/policy.yaml` | What to **do** about it, and how much risk is acceptable |

That pair is a **domain pack**. Packs for `insurance`, `hr`, `healthcare` and
[`india_customer`](#indian-customer-data) are included.
Adding your own needs no Python.

Anything the engine does not recognise is removed, not passed through.

## Install

You need Python 3.11 or newer and [Poetry](https://python-poetry.org/).

```bash
git clone https://github.com/ishanema1/privacy-engine-oss.git
cd privacy-engine-oss
poetry install
```

Installation also downloads a small spaCy language model used for free-text redaction.
Run every command below from the repository root.

## First run (five minutes)

The repository includes synthetic sample data, so you can try it straight away.

**1. See how columns are classified.** This reads column names and types, not rows.

```bash
poetry run privacy-engine classify --input-path tests/fixtures/golden_hr.csv --domain-pack hr
```

```
FIELD                   DTYPE       CATEGORY                    RULE
employee_id             string      direct_identifier           employee_id_exact
date_of_birth           string      quasi_identifier            dob_exact
salary                  float       sensitive_attribute         salary_regex
department              string      quasi_identifier            department_exact
notes                   string      free_text                   notes_free_text_exact
```

*(Output trimmed.)*

**2. Set a key.** Pseudonymisation needs a secret key per pack. There is no default: the
run fails without one.

```bash
export PRIVACY_ENGINE_HMAC_KEY__INSURANCE="$(openssl rand -hex 32)"
```

Keep the key if you need the same person to get the same token in later runs.

**3. Run the pipeline.**

```bash
poetry run privacy-engine run --input-path tests/fixtures/golden_insurance.csv --domain-pack insurance --output-path /tmp/insurance.parquet --reference-date 2026-08-09 2>/tmp/privacy-engine.log
```

```
rows: 600 in -> 511 out
columns suppressed: 3 (gender, internal_flag_x9, occupation)
suppress_rare: 89/600 rows affected (k=5, strategy=drop)

validation: composite_score=0.0531 risk_level=low gate_decision=approve
...
```

**4. Read the manifest.** `/tmp/insurance.parquet.manifest.json` records, for every
column, which rule matched and what was done; which rows and columns were removed; each
risk check's score; and the gate decision. Counts and names, not values.

## The risk gate

| Result | Data file | Manifest | Exit code |
|---|---|---|---|
| `low` | Written | Written | `0` |
| `medium` | Written, recorded as `medium` | Written | `0` |
| `high` | Held | Written | `2` |
| `high` with `--force` | Written, override recorded | Written | `0` |
| `critical`, or a check could not run | Blocked | Written | `2` |
| Any error, including `--force` on a blocked run | Not written | Not written | `1` |

`--force` also needs `--force-reason` and the `PRIVACY_ENGINE_OPERATOR` environment
variable, naming who is overriding. It cannot override a block.

### What the score does not tell you

The score is an indicator, **not a probability**: 0.05 does not mean a 5% chance of
re-identification. A low score does not make a dataset safe against every attack.

- **One bad check can be averaged away.** The total is a weighted average. With the
  tutorial's weights, one person who is unique among 200 gives `prosecutor_risk` 1.0 but
  a total of only 0.20: `low`, and written. **Read the individual checks, not just the
  total.**
- **`suppress_rare` removes small groups**, but only across the rules you list in
  `quasi_id_rules`. List every quasi-identifier you release.
- **Only columns classified as quasi-identifiers are measured.** If a column is
  misclassified, or no quasi-identifier reaches the output, a score of 0 can mean nothing
  was measured.

## Tutorial: describe your own data

We will build a pack for a library's member list.

```bash
mkdir -p domains/library
```

### Step 1: say what each column is

`domains/library/taxonomy.yaml`

```yaml
version: 1
domain: library
rules:
  - id: member_id_exact
    category: direct_identifier
    match_type: exact
    pattern: "member_id"
    description: "Library member number"
  - id: email_exact
    category: direct_identifier
    match_type: exact
    pattern: "email"
    description: "Email address"
  - id: birth_date_exact
    category: quasi_identifier
    match_type: exact
    pattern: "date_of_birth"
    description: "Date of birth"
  - id: loans_exact
    category: non_sensitive
    match_type: exact
    pattern: "books_borrowed"
    description: "Count of loans"
```

### Step 2: say what to do

`domains/library/policy.yaml`

```yaml
version: 1
domain: library
rules:                      # one entry per taxonomy rule id
  member_id_exact:
    levels: [{ action: pseudonymise, config: { token_length: 16 } }]
  email_exact:
    levels: [{ action: suppress_column }]
  birth_date_exact:
    levels: [{ action: generalise_age, config: { band_size: 10, max_plausible_age: 120 } }]
  loans_exact:
    levels: [{ action: passthrough }]
category_fallback:          # used when a rule has no entry above; list every category
  direct_identifier:   { levels: [{ action: suppress_column }] }
  quasi_identifier:    { levels: [{ action: suppress_column }] }
  sensitive_attribute: { levels: [{ action: suppress_column }] }
  free_text:           { levels: [{ action: suppress_column }] }
  special_category:    { levels: [{ action: suppress_column }] }
  non_sensitive:       { levels: [{ action: passthrough }] }
  unclassified:        { levels: [{ action: suppress_column }] }
suppress_rare:              # drop rows that are too easy to single out
  k: 5
  strategy: drop
  quasi_id_rules: [birth_date_exact]
validation:                 # how risk is scored; weights must add up to 1.0
  checks:
    k_anonymity:     { enabled: true, weight: 0.4 }
    uniqueness:      { enabled: true, weight: 0.3 }
    prosecutor_risk: { enabled: true, weight: 0.2 }
    marketer_risk:   { enabled: true, weight: 0.1 }
  thresholds: { medium: 0.25, high: 0.50, critical: 0.75 }
```

### Step 3: make some test data

You do not need real data to develop a pack. Describe fake columns and generate them.

`domains/library/fixtures.yaml`

```yaml
version: 1
locale: en_GB
row_count: 500
seed: 42
fields:
  member_id:
    provider: bothify
    params: { text: "LIB-######" }
  email:
    provider: safe_email
  date_of_birth:
    provider: date_of_birth
    params: { minimum_age: 20, maximum_age: 69 }
  books_borrowed:
    provider: random_int
    params: { min: 0, max: 40 }
  internal_note_code:       # deliberately missing from the taxonomy
    provider: bothify
    params: { text: "??-##" }
```

```bash
poetry run privacy-engine generate-synthetic --domain-pack library --output-path /tmp/members.csv
```

### Step 4: run it

```bash
export PRIVACY_ENGINE_HMAC_KEY__LIBRARY="$(openssl rand -hex 32)"
```

```bash
poetry run privacy-engine run --input-path /tmp/members.csv --domain-pack library --output-path /tmp/safe.csv --sink-format csv --reference-date 2026-01-01
```

```
rows: 500 in -> 500 out
columns suppressed: 2 (email, internal_note_code)
suppress_rare: 0/500 rows affected (k=5, strategy=drop)

validation: composite_score=0.0212 risk_level=low gate_decision=approve
```

```
member_id,date_of_birth,books_borrowed
3a9f0cb2060bbd28,50-59,8
a4eed5f5e59562dc,30-39,8
```

Your tokens will differ, because your key does. Note what happened:

- `member_id` became a token.
- `date_of_birth` became a ten-year band.
- `email` was removed because the policy says so.
- `internal_note_code` was removed because **nothing described it**.

## Watch the gate block a release

Now make a mistake on purpose. In `domains/library/policy.yaml`:

1. Change the `birth_date_exact` level to `[{ action: passthrough }]`.
2. Delete the whole `suppress_rare` block.
3. Add `k: 5` directly under `validation:`.

Run the same command with `--output-path /tmp/leaky.csv`:

```
validation: composite_score=0.9930 risk_level=critical gate_decision=block
  k_anonymity: ok score=1.0000
  marketer_risk: ok score=0.9900
  prosecutor_risk: ok score=1.0000
  uniqueness: ok score=0.9800
output: NOT WRITTEN -- gate decision is BLOCK
```

Exact birth dates make almost every row unique, so no data file is written. Only the
manifest appears, so the refusal is on record. (`ok` means the check ran, not that the
result was good.) Undo your three changes before continuing.

## Indian customer data

`domains/india_customer` is an example pack for names, Aadhaar, PAN, mobile numbers, PIN
codes and income. Try it with fabricated data:

```bash
poetry run privacy-engine generate-synthetic --domain-pack india_customer --output-path /tmp/india.csv
export PRIVACY_ENGINE_HMAC_KEY__INDIA_CUSTOMER="$(openssl rand -hex 32)"
poetry run privacy-engine run --input-path /tmp/india.csv --domain-pack india_customer --output-path /tmp/india_safe.csv --sink-format csv --reference-date 2026-12-02
```

| Column | What the example does |
|---|---|
| Aadhaar number, email, gender | Removed |
| Customer ID, name, PAN, mobile | Replaced with keyed tokens |
| Date of birth | Ten-year age band |
| PIN code | First three digits (sorting district) |
| Annual income | Range |

These are example choices, **not** a statement of what the DPDP Act or any other law
requires. The output is pseudonymised, not anonymous. The Docker image does not include
this pack.

The columns in that table are handled **by column name**, not by finding values: the
name column is tokenised because the taxonomy lists it, not because anything recognised a
name. Free-text redaction is a separate, detection-based path.

**Notes columns are removed.** The pack has free-text patterns for Aadhaar, PAN and mobile
numbers, but the English language model misses too many Indian names to redact safely.
Fully removed from a synthetic test set of 96 sentences (threshold 0.4):

| Value | Removed |
|---|---|
| Aadhaar | 24 of 24 |
| PAN | 36 of 36 |
| Mobile | 35 of 36 |
| Email | 12 of 12 |
| Names | 70 of 84 |

These figures are for free-text detection only, on template sentences. They are not a
recall guarantee, so expect worse on real notes, and never rely on name detection as the
only protection.

See [using this in a DPDP programme](docs/guides/dpdp.md) for what the tool helps with and
what remains your organisation's job.

## Concepts

### Categories

| Category | Meaning | Examples |
|---|---|---|
| `direct_identifier` | Identifies a person on its own | name, email, account number |
| `quasi_identifier` | Identifies in combination | birth date, postcode, job title |
| `sensitive_attribute` | What you would not want linked to someone | salary, claim amount |
| `special_category` | UK/EU GDPR Art. 9 data | health, ethnicity, religion |
| `free_text` | Unstructured writing | case notes |
| `non_sensitive` | Safe to keep | currency code |
| `prohibited` | Must never be stored; the run aborts | card CVV |
| `unclassified` | No rule matched; removed | |

A taxonomy rule matches column names by `exact`, `substring` or `regex`.

### Actions

| Action | Effect |
|---|---|
| `suppress_column` | Removes the column |
| `pseudonymise` | Replaces each value with a keyed HMAC token |
| `generalise_age` | Birth date to age band |
| `generalise_date` | Date to day, week, month, quarter or year |
| `generalise_numeric_band` | Number to range |
| `generalise_structured_code` | Truncates a code, such as a postcode, to a named level |
| `redact_free_text` | Finds and removes entities in text; needs a recall benchmark |
| `reversible_encrypt` | Optional, reversible; needs your own Vault or OpenBao |
| `passthrough` | Keeps the value unchanged |

### Risk checks

Quasi-identifier columns that survive into the output are grouped, and:

| Check | Question |
|---|---|
| `k_anonymity` | How many rows sit in groups smaller than `k`? |
| `uniqueness` | How many rows are one of a kind? |
| `prosecutor_risk` | How exposed is the worst-off person? |
| `marketer_risk` | How exposed is the average person? |
| `journalist_risk` | Same question against a wider population (needs `population_size`) |
| `l_diversity` | Do groups share one sensitive value? (needs `l`) |

Each scores from 0 to 1. The weighted total picks the level: see
[the risk gate](#the-risk-gate) for what each level does and what the score cannot tell you.

**Next:** the [policy authoring guide](docs/guides/policy_authoring.md) covers every
setting and explains each validation error.

## Other ways to run it

### Dashboard

A read-only view of runs, scores and decisions. It reads the manifests in one folder.

```bash
PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT=/tmp PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH=/tmp/audit.jsonl poetry run streamlit run src/privacy_engine/dashboard/app.py --server.address 127.0.0.1
```

Listening on any other address requires `PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN`.

### HTTP API

Needs an HMAC key set for **every** pack under `domains/` that is to report ready.

```bash
mkdir -p /tmp/pe-jobs
export PRIVACY_ENGINE_API_JOBS_ROOT=/tmp/pe-jobs
export PRIVACY_ENGINE_API_AUDIT_LOG_PATH=/tmp/audit.jsonl
export PRIVACY_ENGINE_API_KEY__RUNNER="$(openssl rand -hex 32)"
export PRIVACY_ENGINE_API_KEY__AUDITOR="$(openssl rand -hex 32)"
poetry run uvicorn privacy_engine.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

In another terminal with the same `PRIVACY_ENGINE_API_KEY__RUNNER` value:

```bash
curl -X POST 'http://127.0.0.1:8000/runs?wait=true' -H "X-API-Key: $PRIVACY_ENGINE_API_KEY__RUNNER" -H 'Content-Type: application/json' -d '{"input_path":"/tmp/members.csv","domain_pack":"library","output_path":"/tmp/api_out.parquet","reference_date":"2026-01-01"}'
```

The API has no TLS of its own; put it behind something that does.

### Docker, databases and the rest

| Topic | Where |
|---|---|
| Docker image and releases | [Reference: Docker](docs/reference.md#docker) |
| Reading from PostgreSQL | [Reference: database source](docs/reference.md#database-source-connector) |
| Reversible tokenisation | [Reference](docs/reference.md#reversible-tokenisation-optional) and [DSAR guide](docs/guides/dsar_and_erasure.md) |
| Amazon ECS | [deploy/ecs](deploy/ecs/README.md) |
| Operations | [Runbook](docs/RUNBOOK.md) |
| Every setting and environment variable | [Reference: configure](docs/reference.md#configure) |

## Security considerations

### Tokens can be linked

`pseudonymise` gives the same token for the same value and key (ignoring case and
surrounding spaces), across runs, files and columns. That keeps joins working, and also:

- Anyone holding several outputs made with one key can connect a person's records.
- Anyone holding the key can test guesses, such as every likely phone number.
- Use a different key value for each pack, environment and recipient. The variable is
  named per pack, but nothing stops you reusing one value.

**There is no rotation for this key.** If you change it, every token changes: new output
no longer joins to old, and old files keep their old tokens. The manifest records the
variable name, not which key value was used (`key_version` is always `v1`), so keep your
own record. The `rotate-subject-key` command applies only to the optional
`reversible_encrypt` action.

### Protect what surrounds the data

- Keep keys in a secret manager. Never commit them.
- Restrict access to input files, output files, audit logs and API job folders.
- Treat manifests as sensitive. They hold no row values, but show column names, rules,
  counts, file paths and any override reason. Do not type personal data into
  `--force-reason`.
- The API and dashboard have no TLS. Put them behind a proxy that provides it, and do not
  expose either publicly without authentication.
- The engine does not encrypt input or output files.

## Troubleshooting

| You see | Do this |
|---|---|
| `required HMAC key for domain pack ... is not set` | Export `PRIVACY_ENGINE_HMAC_KEY__<PACK>` (pack name in capitals) |
| Many log lines during redaction | They go to stderr; redirect with `2>run.log` |
| A column vanished | Check `classify`: `unclassified` columns are removed |
| `gate_decision=block` | Generalise quasi-identifiers more, or suppress them. The manifest shows which checks scored high |
| Most rows dropped | Too many distinct combinations for `k`; use wider bands |
| A policy error at startup | See the [troubleshooting table](docs/guides/policy_authoring.md) |

## What it does not do

- Make data anonymous or establish legal compliance.
- Guarantee that free-text redaction catches everything. Recall is measured on a
  synthetic benchmark, not on your data.
- Handle nested values, one-to-many records or sequences such as transaction histories.
- Measure disclosure beyond quasi-identifier linkage and l-diversity. A direct identifier
  you choose to keep is recorded in the manifest, not scored.
- Run as multiple coordinated instances, or give each dashboard user their own login.

[`TRANSFORM_COVERAGE.md`](TRANSFORM_COVERAGE.md) lists which kinds of field are supported.

## Contributing

A good first contribution is a new [domain pack](#tutorial-describe-your-own-data): YAML
and synthetic data, no engine code.
See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, checks and the rules a change must keep.
Report security problems as described in [SECURITY.md](SECURITY.md). Design decisions are
recorded in [docs/adr](docs/adr).

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Dependencies keep their
own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
