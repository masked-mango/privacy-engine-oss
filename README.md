# Privacy Engine

A domain-agnostic privacy engine: a policy-driven layer that sits between raw data and
its consumers. It ingests tabular data, classifies sensitive fields, applies privacy
transformations, quantifies re-identification risk, gates release on that risk, and
writes governed output to downstream sinks.

Field-type coverage lives in [`TRANSFORM_COVERAGE.md`](./TRANSFORM_COVERAGE.md); read it
before touching a transform, and see [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the rules a
change must keep. Citations of `CLAUDE.md` or `PHASE_*` documents refer to internal planning
notes that are not part of this repository.

**Product posture: irreversible pseudonymisation by default.** The shipped product
(`insurance`, `hr`, `healthcare`) never requires a Vault connection — every domain pack
that ships runs with zero `PRIVACY_ENGINE_VAULT_*` configuration, verified directly
(`docs/adr/0044`). **Reversible tokenisation is available as an optional, disclosed,
customer-configured capability** — a domain pack that routes a field through
`reversible_encrypt` (Phase 5) requires the operator to supply their own Vault- or
OpenBao-compatible transit endpoint; nothing about that endpoint is shipped, and
nothing in the default deployment depends on it existing. See "Reversible
tokenisation (optional)" below for what that capability is, how to enable it, and the
support boundary that comes with enabling it. Per-subject encryption
(`reversible_encrypt`), crypto-shredding erasure, audit-logged detokenisation, and key
rotation are all built and verified against a real Vault, with a dedicated pack
(`domains/tokenisation_demo/`, kept in the repo for the test suite, excluded from the
shipped image) exercising the whole mechanism end to end.

**Phase 6 — production hardening — is complete.** Structured logging with
concurrency-safe `run_id` binding, Prometheus metrics under a closed label
allowlist, a shared append-only audit trail (`run_completed` / `detokenisation` /
`erasure`), file-backed job state with restart recovery, a FastAPI surface
(two roles, no detokenise/force endpoints), a multi-stage Docker image, an
extended CI pipeline, and an operational runbook (`docs/RUNBOOK.md`) demonstrating
six scenarios with real captured output — see [`docs/adr/0030`](./docs/adr/0030-shared-audit-trail-envelope-and-run-completed-entries.md)
through [`docs/adr/0038`](./docs/adr/0038-erase-subject-cli-command-and-erasure-audit-event.md).
The Docker image has been built and run against a real engine, including a real bug
found and fixed on first run — see the Docker section below and
[`docs/adr/0035`](./docs/adr/0035-docker-multi-stage-image-and-verification.md) §0.

## Install

Requires Python 3.11+ and [Poetry](https://python-poetry.org/).

```bash
poetry install
```

## Configure

Settings are resolved with explicit precedence: field defaults → an optional
`--config` YAML file → `PRIVACY_ENGINE_*` environment variables → explicit CLI flags
(highest). See `src/privacy_engine/config/` and
[`docs/adr/0004-config-precedence.md`](./docs/adr/0004-config-precedence.md) for why
this is implemented explicitly rather than left to a library default.

| Key                   | CLI flag                | Env var                              | Default    |
|------------------------|--------------------------|----------------------------------------|------------|
| `input_path`           | `--input-path`           | `PRIVACY_ENGINE_INPUT_PATH`            | *required* |
| `input_format`         | `--input-format`         | `PRIVACY_ENGINE_INPUT_FORMAT`          | `csv` (`csv`\|`parquet`\|`database`) |
| `domain_pack`          | `--domain-pack`          | `PRIVACY_ENGINE_DOMAIN_PACK`           | *required* |
| `domains_root`         | `--domains-root`         | `PRIVACY_ENGINE_DOMAINS_ROOT`          | `domains`  |
| `log_level`            | `--log-level`            | `PRIVACY_ENGINE_LOG_LEVEL`             | `INFO`     |
| `output_path`          | `--output-path`          | `PRIVACY_ENGINE_OUTPUT_PATH`           | *required for `run`* |
| `sink_format`          | `--sink-format`          | `PRIVACY_ENGINE_SINK_FORMAT`           | `parquet`  |
| `manifest_path`        | `--manifest-path`        | `PRIVACY_ENGINE_MANIFEST_PATH`         | `<output_path>.manifest.json` |
| `max_quarantine_rate`  | `--max-quarantine-rate`  | `PRIVACY_ENGINE_MAX_QUARANTINE_RATE`   | `0.5`      |
| `redaction_benchmarks_path` | `--redaction-benchmarks-path` | `PRIVACY_ENGINE_REDACTION_BENCHMARKS_PATH` | `tests/fixtures/redaction_benchmarks.json` |
| *(CLI-only)*           | `--reference-date`       | —                                       | today, resolved once at entry |
| *(CLI-only)*           | `--force` / `--force-reason` | —                                   | `false` / *none* |

`reference_date` is deliberately CLI-only, not a `--config` file key — baking "today"
into a committed config file would go stale. HMAC pseudonymisation keys are resolved
from the environment, never a config file or CLI flag — see `config/keys.py` and
`docs/adr/0007`; a domain pack `<PACK>` reads
`PRIVACY_ENGINE_HMAC_KEY__<PACK_UPPER>`, and the process fails loudly at startup if
that variable is unset for a pack actually being run.

**Vault (`reversible_encrypt`)** — only required for a pack that actually routes a
rule to `reversible_encrypt` (`policy.subject_id_field` set); a pack that doesn't
never needs any of the following set, and the process never attempts to reach Vault
for it. See `vault/config.py`, `config/keys.py`, and `docs/adr/0025`–`0027`.

| Env var | Purpose | Default |
|---|---|---|
| `PRIVACY_ENGINE_VAULT_ADDR` | Vault server address | *required* |
| `PRIVACY_ENGINE_VAULT_TOKEN` | Vault auth token | *required* |
| `PRIVACY_ENGINE_VAULT_MOUNT_POINT` | Transit secrets engine mount point | `transit` |
| `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__<PACK_UPPER>` | HMAC key deriving Vault key *names* from subject ids | *required* |
| `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` | Confirms the subject-key naming *algorithm* itself hasn't changed since the keys already in Vault were created | *required* |

Deliberately global, not per-pack, for the Vault address/token/mount (one Vault
instance for the whole engine — the per-subject separation crypto-shredding needs
already comes from Vault's own key namespacing, not from which credentials reached
it). The subject-key-naming key IS scoped per pack, like the HMAC key, and is a
**separate key from it** — mixing the two purposes would violate ordinary
key-separation hygiene. At startup, a pack using `reversible_encrypt` also has its
Vault key's convergent-encryption configuration verified (`docs/adr/0026`); a
misconfigured Vault fails the run before any row is read, never silently.

`PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` is a different kind of check from
every other variable in this table: it isn't a secret, and it isn't scoped per pack —
it's an operator's explicit, every-deployment confirmation that this build's
subject-key naming algorithm (`vault/subject_keys.py`) still matches the keys already
present in Vault. Must equal `SUBJECT_KEY_NAMING_SCHEME_VERSION` exactly (currently
`1`) — a mismatch in *either* direction (rolling forward to a changed scheme, or back
to an older one) aborts before any Vault call. See `docs/adr/0037` and
`docs/RUNBOOK.md`'s rollback procedure.

`redaction_benchmarks_path` points at the committed release artifact
`policy/validator.py`'s `min_redaction_recall` startup check consults for any pack
routing a rule to `redact_free_text` — never read for a pack that doesn't (see
`docs/adr/0023`).

**`PRIVACY_ENGINE_OPERATOR`** (env var only — deliberately *not* a `Settings` field,
so it can never be supplied by a `--config` file, and deliberately has no CLI flag
substitute): identifies who is invoking `--force`. Required, alongside
`--force-reason`, whenever `--force` is passed — never a fallback to `$USER` or the
process owner. See `docs/adr/0019`.

## Run

**Classify only** — reads schema, classifies every column, prints a report. Never
reads a row of data (`Source.read_schema()` only):

```bash
poetry run privacy-engine classify \
  --input-path tests/fixtures/golden_insurance.csv \
  --input-format csv \
  --domain-pack insurance
```

Add `--output-format json` for machine-readable output. Each classification shows
every category a field carries (`categories`), not just one — a field matched via a
taxonomy `union_group` (see below) genuinely has more than one.

**Full pipeline** — classify → transform → suppress-rare → validate → gate → write
(if approved) → manifest, end to end:

```bash
export PRIVACY_ENGINE_HMAC_KEY__INSURANCE="a-real-secret-key-not-this-one"
poetry run privacy-engine run \
  --input-path tests/fixtures/golden_insurance.csv \
  --input-format csv \
  --domain-pack insurance \
  --output-path /tmp/out.parquet \
  --reference-date 2026-08-09
```

Prints run id, row counts, columns suppressed (and, if `output_allowlist` is
configured, columns dropped by the allowlist specifically), `suppress_rare` results,
any quarantined values, the **validation summary** (below), then the output and
manifest paths. Exit code is `0` on `approve`, `2` on `hold`/`block` (data was not
written, but the run itself did not crash), `1` on a genuine error.

## Validation and the release gate

Every `run` measures re-identification risk over the *final* released output — after
`suppress_rare`, before the sink is ever written to — and gates on the result
(`CLAUDE.md` §1 rule 7: "no output reaches a sink without a validation verdict
attached"). Six checks (`validate/registry.py`): `k_anonymity`, `uniqueness`,
`prosecutor_risk`, `marketer_risk`, `journalist_risk`, `l_diversity` (`docs/adr/0041`,
Phase 7 — measures attribute diversity within a quasi-identifier group, catching the
homogeneity attack k-anonymity alone leaves open). Each enabled check's score
(`0.0` = no risk, `1.0` = maximal) is combined into one weighted `composite_score`,
mapped through `policy.yaml`'s `validation.thresholds` into a `risk_level`, which
determines the **gate decision**:

| `risk_level` | Data written? | Meaning |
|---|---|---|
| `low` | yes | Auto-approved. |
| `medium` | yes | Written, but flagged prominently — not a silent pass. |
| `high` | **no** | Held. Overridable with `--force`. |
| `critical` | **no** | Blocked. `--force` is refused, always. |

The quasi-identifier set each check groups on comes from **classification
provenance intersected with the columns actually present in the output** — never
from `suppress_rare`'s own `quasi_id_rules`. Those two can legitimately differ (a
narrow `quasi_id_rules` only controls *enforcement*; the checks still *measure* the
full released QI surface), and when they do, the checks correctly flag the gap —
see `docs/adr/0018`'s section on measurement vs. enforcement scope, and
`domains/healthcare/policy.yaml`'s own comment, which deliberately demonstrates this:
its golden run is **blocked** by design.

**Overriding a `hold`:**

```bash
export PRIVACY_ENGINE_OPERATOR="i.ema"
poetry run privacy-engine run \
  --input-path tests/fixtures/golden_hr.csv \
  --input-format csv \
  --domain-pack hr \
  --output-path /tmp/out.parquet \
  --reference-date 2026-08-09 \
  --force --force-reason "urgent release, approved by DPO"
```

Both `--force-reason` and `PRIVACY_ENGINE_OPERATOR` are required whenever `--force`
is passed, regardless of what the run's actual risk level turns out to be — refused
otherwise, naming what's missing. A `critical` (or unscored) run **never** accepts
`--force`, under any circumstances (`docs/adr/0019`).

**`policy.yaml`'s `validation:` block:**

```yaml
validation:
  k: 5                          # optional; falls back to suppress_rare.k
  l: 2                          # optional; l_diversity threshold, no fallback source
  population_size: 4200000      # optional; enables journalist_risk (docs/adr/0018)
  checks:
    k_anonymity:      { enabled: true,  weight: 0.3 }
    uniqueness:       { enabled: true,  weight: 0.3 }
    prosecutor_risk:  { enabled: true,  weight: 0.1 }
    marketer_risk:    { enabled: true,  weight: 0.1 }
    journalist_risk:  { enabled: false }
    l_diversity:      { enabled: true,  weight: 0.2 }
  thresholds:
    medium: 0.25
    high: 0.50
    critical: 0.75
```

Required on every pack (`CLAUDE.md` §1 rule 7 leaves no "skip validation" path).
Enabled checks' weights must sum to `1.0`; thresholds must be strictly increasing,
all in `[0, 1]`. All checked at startup, before any data is read — see
`policy/validator.py` and `docs/adr/0018`.

## Domain packs and `policy.yaml`

Each `domains/<pack>/` directory is data, not code (`CLAUDE.md` §2): `taxonomy.yaml`
(field-name patterns → categories) and `policy.yaml` (category/rule → transform
ladder). Onboarding a new domain requires zero changes under `src/privacy_engine/` —
enforced by `tests/architecture/test_no_domain_terms_in_core.py`.

**Writing a new pack:** see [`docs/guides/policy_authoring.md`](./docs/guides/policy_authoring.md)
— every startup validator that can reject your YAML, worked examples from a real
shipped pack, and a troubleshooting table mapping each validator error message to the
section that fixes it.

**`policy.yaml` shape**, per rule or category fallback:

```yaml
rules:
  email_exact:
    levels:
      - action: pseudonymise
        config: { token_length: 16 }
    # justification: required only when this entry is special-category-reachable
    # (see below) and its action is not suppress_column; forbidden otherwise.
category_fallback:
  direct_identifier: { levels: [{ action: suppress_column }] }
  # ... one entry per Category, including special_category (required, no default)
output_allowlist: null   # or a list of field names to restrict the run's output to
suppress_rare:
  k: 5
  strategy: drop
  quasi_id_rules: [dob_exact]
```

**Ladders must be monotonic**: each level's action must be at least as restrictive
as the previous one (`suppress_column` > any generalise/pseudonymise action >
`passthrough`) — checked at startup, not required to end in `suppress_column`. See
`docs/adr/0016`.

**`special_category`** (GDPR Art. 9 — the complete list is in `docs/adr/0014`)
defaults to `suppress_column` in every shipped pack. Retaining a special-category
field under any other action requires a `justification` block on that rule (or on
`category_fallback.special_category`, for a pack-wide non-suppress default):

```yaml
justification:
  article_6_basis: "Art. 6(1)(f) legitimate interests — service quality analysis"
  article_9_condition: "Art. 9(2)(h) health or social care management"
  author: "i.ema"
  recorded_on: 2026-08-10
  note: "Year granularity agreed with the DPO; see DPIA-2026-014."
```

This records a documented rationale; it does not by itself establish legal
compliance — see `docs/adr/0014`.

**`union_group`** (taxonomy-level, not policy-level) lets a field carry more than one
category: two same-tier rules sharing a `union_group` value both apply to a field
that matches both, instead of raising an ambiguous-match error. See
`domains/healthcare/taxonomy.yaml` for a worked example and `docs/adr/0013`.

**`recognizers.yaml`** (optional, like `column_aliases.yaml`) declares pack-specific
structured-identifier `PatternRecognizer`s — regex is right for a fixed-format code
and wrong for a name, so these extend `redact_free_text`'s NER pass, never replace
it:

```yaml
recognizers:
  - entity: POLICY_NUMBER
    patterns:
      - name: policy_number_format
        regex: '\bPOL-[0-9]{6}\b'
        score: 0.9
    context: [policy, policy number]
```

A rule routed to `redact_free_text` (`config: { threshold: 0.4 }`, plus optional
`model_name`/`model_version`) must have a matching, sufficiently-recalling entry in
`tests/fixtures/redaction_benchmarks.json` or the pack fails to start —
`min_redaction_recall` / `min_redaction_recall_per_entity` in `validation:` declare
the floor(s). See `docs/adr/0021`–`0023` and `TRANSFORM_COVERAGE.md` §7.

**`output_allowlist`** restricts a run's output to exactly the listed field names
(declared against post-alias canonical names) — a field that would otherwise resolve
to a real action is instead forced to `suppress_column` and tracked separately in the
manifest's `columns_dropped_by_allowlist`. `null` (the default) is unrestricted. See
`docs/adr/0015`.

## The run manifest (v5)

Every `run` produces a JSON manifest — **always**, even on `hold`/`block`, where it
is the run's *only* artefact (a deliberate, stated exception to "outputs together or
not at all," `docs/adr/0019`): `run_id`, `pipeline_version` (currently `"5"`),
`domain_pack_version`, `policy_version`, row counts, and, per column:
`categories`/`matched_rules` (plural — a field can carry more than one),
`resolved_by` (which rule or fallback actually won resolution), `justification` (if
any), the action and config applied, and quarantine counts. `columns_suppressed`,
`columns_dropped_by_allowlist` (a labelled subset), `allowlist_entries_unmatched`,
and `suppress_rare_skipped_rules` are recorded separately, never silently.

Phase 3 added: `validation` (per-check detail — status, score, `reason_code`, and, for
`journalist_risk` when it ran, the `estimator`'s stated assumptions), `composite_score`,
`risk_level`, `gate_decision` (**required**, never optional), `gate_override` (present
only when `--force` actually changed a decision — records both the override and what
it replaced), `weights_renormalised` / `checks_not_configured` (so a composite over
two checks is never mistakable for one over four), and `direct_identifiers_released`
— output columns carrying `DIRECT_IDENTIFIER` that were not pseudonymised or
suppressed, recorded because every validation check measures quasi-identifier
linkage only and would otherwise stay silent about a raw direct identifier release
(e.g. insurance's confirmed `ssn_exact → passthrough`) — recorded, never scored.

Phase 4 adds: `free_text_columns_released` — output columns whose resolved action is
`redact_free_text` (empty for a pack that routes nothing to it, still the common
case) — and `redaction_benchmarks_consulted`, one entry per distinct
`(model_name, model_version, threshold, recognizer_set_hash)` lookup key actually
used to authorise the release, each carrying the `overall_recall` value that was
checked against the pack's `min_redaction_recall` floor. The two fields are always
empty or non-empty together (a manifest invariant, not just a convention) — see
`docs/adr/0023`. See `docs/adr/0016` for the v1 → v2 shape change, `docs/adr/0017`/
`0019` for the v2 → v3 one.

Phase 5 adds: `reversible_tokens_released` — output columns whose resolved action is
`reversible_encrypt` (empty for every shipped pack today) — and
`subject_key_naming_key_identifier`, the env var *name* (never the key value) used to
derive this run's per-subject Vault key names. Recorded because reversible ciphertext
is a categorically different risk from everything else this engine releases — unlike
every other protective action, it has a path back to the original value given Vault
access — which no validation check measures; recorded, never scored, same treatment
as `direct_identifiers_released`/`free_text_columns_released`. Deliberately **not** a
single global key version the way pseudonymisation's `key_identifier`/`key_version`
are: `reversible_encrypt`'s key material is genuinely per-subject (crypto-shredding),
so there is no one Vault key version to name for a whole run. See `docs/adr/0027` for
the v4 → v5 shape change.

## Test

```bash
poetry run pytest
poetry run ruff check .
poetry run ruff format --check .
poetry run mypy --strict src/privacy_engine
poetry run pytest --cov=src/privacy_engine/classify --cov=src/privacy_engine/transforms \
  --cov=src/privacy_engine/policy --cov=src/privacy_engine/validate --cov=src/privacy_engine/vault \
  --cov=src/privacy_engine/observability --cov-fail-under=90
```

The command above is `PHASE_6_PLAN.md` §6.1's coverage gate, verbatim — the same
one `.github/workflows/ci.yml` runs, so this README, the CI workflow, and a local
run can never silently drift apart on what "the coverage gate" means. `jobs/` and
`api/` (added after §6.1 named its six packages) are covered by their own test
suites, measured separately at 98%+, not folded into this specific command.

`tests/integration/test_vault_integration.py` needs a real dev-mode Vault and is
skipped (not failed) without one — set `PRIVACY_ENGINE_VAULT_ADDR`/`_TOKEN` to run it:

```bash
vault server -dev -dev-root-token-id=dev-only-not-a-secret &
export PRIVACY_ENGINE_VAULT_ADDR=http://127.0.0.1:8200
export PRIVACY_ENGINE_VAULT_TOKEN=dev-only-not-a-secret
poetry run pytest tests/integration/test_vault_integration.py
```

## Design decisions

Non-obvious choices are recorded as ADRs in [`docs/adr/`](./docs/adr/): domain
agnosticism enforcement, the error hierarchy split, the taxonomy matching/ambiguity
strategy (including `union_group`, ADR 0013), configuration precedence, HMAC key
scoping, pseudonymisation and date/structured-code generalisation design, the
`policy/` package and its rank/config-equality/ladder-monotonicity rules (ADR 0016),
special-category handling and `Justification` (ADR 0014), `output_allowlist`
(ADR 0015), the five validation checks and the journalist-risk estimator (ADR 0018),
the `SuppressionReport` reshape (ADR 0017), gate semantics and `--force`
(ADR 0019), why ladder escalation stays deferred (ADR 0020), why free-text
redaction is a Transform and not a Classifier (ADR 0021), the two distinctly-scoped
leakage scans (ADR 0024), and model pinning/determinism/the measured row-wise
throughput cost for `redact_free_text` (ADR 0023). Phase 5 adds: the crypto-shredding
erasure mechanism and `reversible_encrypt` naming, chosen only after a spike against a
real Vault (`docs/spikes/0001-vault-key-destruction.md`, ADR 0025); convergent
encryption's determinism contract and its declared equality-leak trade-off (ADR 0026);
and subject routing, the third documented pure-Polars exception (`reversible_encrypt`
is network-bound *and* batches by a per-row-derived key, distinct from both existing
exceptions — measured against a real Vault), rank placement, and manifest visibility
(ADR 0027). `detokenise()` and its append-only audit log — the audit entry is
written and confirmed *before* any Vault decrypt call is made, never after, enforced
at the code level rather than just the build-order level (`PHASE_5_PLAN.md` §1.3) —
are ADR 0028. `rotate_subject_key` (proactive hygiene, structurally distinct from
erasure — never touches a version floor or trims) and why the golden tokenisation
pack's test asserts round-trip correctness rather than byte-comparison (convergent
ciphertext depends on Vault-instance-specific key material, so there is nothing to
commit an expected byte-exact output against) are ADR 0029.

**Phase 6** adds: the shared audit-trail envelope absorbing Phase 5's
detokenisation log (ADR 0030); the closed metric-label allowlist, enforced by
inspecting a dedicated `CollectorRegistry` rather than trusting convention
(ADR 0031); concurrency-safe `run_id` binding — `bound_run_id`'s restore-on-exit
semantics, verified under real thread-pool reuse, not merely reasoned about
(ADR 0032); file-backed job state and unconditional restart recovery (ADR 0033);
the FastAPI surface's two non-overlapping roles, why `force`/detokenise stay
CLI-only, and the response-model type-and-name allowlist (ADR 0034); the
multi-stage Docker image, later confirmed for real in Phase 7 against a live
Docker engine — including a genuine `WORKDIR`-mismatch bug the first real build
found and fixed (ADR 0035); the CI coverage-gate fix and the Docker
build/verify/scan job (ADR 0036); the subject-key naming-scheme version guard a
rollback procedure depends on, built after the runbook found it did not exist
(ADR 0037); and the `erase-subject` CLI command plus the `erasure` audit event,
built after the runbook found *that* did not exist either (ADR 0038).

**Phase 7** adds: domain-agnostic, config-declared Faker synthetic generation and why
the postcode-pool bounding decision matters (ADR 0039); the database source connector,
its structured-config-only rule, and the total-ordering-key determinism trap it exists
to close (ADR 0040); the l-diversity check, its shared-degenerate-state extraction, and
the `l`/`l_threshold` alias forced by an E741 collision (ADR 0041); and the dashboard's
mechanical read-only boundary — why the access gate reads Streamlit's own resolved
`server.address` instead of a second, independently-configured setting that could drift
from it (ADR 0042); and the two authoring guides — why every policy-guide example is
pulled from a real shipped pack rather than invented, and why the DSAR guide's
vocabulary constraint is quoted verbatim rather than paraphrased (ADR 0043).

**After Phase 7**, an external packaging review raised whether the Vault dependency
blocks shipping this as a container product; ADR 0044 records the answer (no code
removal needed — Vault was already gated behind one conditional and no shipped pack
used it) and the resulting decision to document reversible tokenisation as an
optional, disclosed capability rather than a standing requirement (ADR 0044).

## Reversible tokenisation (optional)

**Off by default.** None of the three shipped domain packs (`insurance`, `hr`,
`healthcare`) route any field through `reversible_encrypt`, and the shipped Docker
image does not include `domains/tokenisation_demo/` (the pack that does) — verified
directly, not assumed (`docs/adr/0044`): all three shipped packs resolve and run with
zero `PRIVACY_ENGINE_VAULT_*` environment variables set, and `GET /ready` reports
`{"status":"ready","reasons":[]}` with no Vault reachable at all.

**What this means for DSAR.** Subject *access* ("what do you hold about me?") requires
resolving a token back to its original value — that requires reversibility, and the
default deployment does not have it, by design: `pseudonymise`'s HMAC output is a
one-way token nobody, including this engine, can reverse. This is a stronger default
privacy posture, not a missing feature — see
[`docs/guides/dsar_and_erasure.md`](./docs/guides/dsar_and_erasure.md)'s own framing of
why "we removed DSAR" is the wrong way to describe this.

**To enable it:** author a domain pack rule with `action: reversible_encrypt`
(`docs/adr/0027`) and supply your own Vault- or Vault-API-compatible (e.g. OpenBao,
MPL-2.0) transit endpoint via `PRIVACY_ENGINE_VAULT_ADDR`/`PRIVACY_ENGINE_VAULT_TOKEN`.
Nothing about that endpoint is shipped with this product, and enabling the capability
makes the endpoint's own availability and security your responsibility — this engine
talks to it through one seam (`core.types.VaultClient`), verifies its convergent-
encryption configuration at startup, and fails closed with a named, actionable error
if the required configuration is missing or inconsistent (see `docs/adr/0037`'s
naming-scheme guard for the sharpest example). It does not manage, secure, or back up
the transit endpoint itself.

Everything below this point — `detokenise`, `rotate-subject-key`, `erase-subject` — is
how you use the capability once it is enabled; none of it is reachable by a domain
pack that never routes to `reversible_encrypt`.

## `detokenise` — the DSAR access-request command

**Drafting a customer-facing response?** See
[`docs/guides/dsar_and_erasure.md`](./docs/guides/dsar_and_erasure.md) first — it
carries the exact wording an erasure response must use (and must never be softened
to), verbatim from `PHASE_5_PLAN.md` §2.1's standing constraint.

```bash
export PRIVACY_ENGINE_OPERATOR="i.ema"
export PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__INSURANCE="a-real-secret-key-not-this-one"
poetry run privacy-engine detokenise \
  --domain-pack insurance \
  --subject-id "the subject's raw identifier" \
  --field-name ssn \
  --ciphertext "vault:v1:..." \
  --audit-log-path /var/log/privacy-engine/detokenise-audit.jsonl
```

Recovers the plaintext behind one or more `reversible_encrypt` ciphertext strings
(`--ciphertext` is repeatable, for a batch under one subject) previously produced by
`run`. `PRIVACY_ENGINE_OPERATOR` is required — never a fallback to `$USER` or the
process owner, the same discipline `run --force` already enforces — and every call
writes an audit entry (the derived Vault key name, never the raw subject id; field
name; operator; ciphertext count; timestamp) *before* attempting to decrypt, whether
or not the decrypt itself succeeds. Takes explicit ciphertext the caller already has,
not a whole output file — see `docs/adr/0028` for why locating a subject's rows
within a file is a separate, not-yet-built concern.

```bash
export PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__INSURANCE="a-real-secret-key-not-this-one"
poetry run privacy-engine rotate-subject-key \
  --domain-pack insurance \
  --subject-id "the subject's raw identifier"
```

`rotate-subject-key` is proactive Vault key hygiene for one subject — not erasure,
and structurally distinct from it (`docs/adr/0029`): it creates a new key version;
every `reversible_encrypt` call made afterward uses it automatically, and every
ciphertext already encrypted under an older version stays fully decryptable. Unlike
`detokenise`, it discloses no subject data, so it needs no `PRIVACY_ENGINE_OPERATOR`
and writes no audit entry.

```bash
export PRIVACY_ENGINE_OPERATOR="i.ema"
export PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__INSURANCE="a-real-secret-key-not-this-one"
poetry run privacy-engine erase-subject \
  --domain-pack insurance \
  --subject-id "the subject's raw identifier" \
  --audit-log-path /var/log/privacy-engine/erasure-audit.jsonl
```

`erase-subject` is the DSAR *erasure* command — genuine, backup-surviving
cryptographic erasure (`docs/spikes/0001`, `docs/adr/0025`) of every
`reversible_encrypt` ciphertext this subject was ever encrypted under.
**Irreversible.** Added in Step 8 (`docs/adr/0038`) after building the runbook
surfaced that `erase_subject` — the tested primitive underneath this command —
had no operator-facing entry point at all. Same discipline as `detokenise`:
requires `PRIVACY_ENGINE_OPERATOR`, and every call writes an audit entry (the
derived Vault key name, never the raw subject id; operator; timestamp) *before*
the erasure is attempted.

## `generate-synthetic` — non-prod fixture generation

```bash
poetry run privacy-engine generate-synthetic \
  --domain-pack insurance \
  --output-path /tmp/synthetic_insurance.csv
```

Generates a synthetic, non-prod dataset for `domain_pack`, driven entirely by
that pack's own `domains/<pack>/fixtures.yaml` (`docs/adr/0039`) — a declared
mapping from column name to a [Faker](https://faker.readthedocs.io/) provider
and its parameters. Every generated column is explicit; there is no
dtype-inferred or name-inferred fallback for a column not listed in the file.
`--row-count`/`--seed` override the file's own declared defaults;
`--output-format csv|parquet` selects the sink.

**Faker output is non-personal by construction** — pure fabrication from
locale rules, no real record ever read or supplied as input; this command has
no path to real data at all. **That claim does not extend to any future
SDV-based generation** (`PHASE_7_PLAN.md` §1 — optional, not yet built): SDV
trains on real data, and its output is personal data until measured
otherwise. Conflating the two is exactly the overclaim
`tests/architecture/test_claim_vocabulary.py`'s new phrases
(`"non-personal"`, `"not personal data"`, `"no re-identification risk"`)
exist to catch.

A pack onboards this capability by writing its own `fixtures.yaml` — see
`domains/insurance/fixtures.yaml` for a worked example, including why its
`postcode`/`date_of_birth` pools are deliberately bounded (an unconstrained
Faker postcode space made every row a unique quasi-identifier combination and
suppressed 100% of a 600-row run at `k=5` — a correct, if uninformative,
gate outcome, not a bug; `docs/adr/0039` decision 7 has the full story).

## Database source connector

```bash
export PRIVACY_ENGINE_DATABASE_URL__CLAIMS_DB="postgresql+psycopg://user:pass@host:5432/mydb"
poetry run privacy-engine run \
  --input-path source_config.yaml \
  --input-format database \
  --domain-pack insurance \
  --output-path /tmp/out.parquet \
  --reference-date 2026-08-20
```

`--input-format database` treats `--input-path` as a **structured config
file**, never a data file — `source_config.yaml` above declares the
connection name, table, columns, a total `ordering_key`, and any
structured filters:

```yaml
database: claims_db          # names PRIVACY_ENGINE_DATABASE_URL__CLAIMS_DB
schema: public                # optional; Postgres-specific
table: claims
columns: [claim_id, policy_number, amount, status]
ordering_key: [claim_id]      # must be unique across the returned rows
filters:
  - column: status
    operator: eq
    value: active
```

**Never arbitrary SQL** — there is no `query:` escape hatch; the connector
builds every query from these structured fields via SQLAlchemy Core, so
identifier quoting and value parameterisation are never hand-rolled string
interpolation (`docs/adr/0040`).

**The determinism trap this exists to close**: a SQL query with no total,
verified ordering has no guaranteed row order between runs (`CLAUDE.md`
§4) — `ordering_key`'s declared uniqueness is checked against the *real
rows this run returned*, every run, never merely trusted from the
declaration. A duplicate or a `null` in the ordering key aborts the run
(`OrderingKeyNotUniqueError`) rather than silently producing
nondeterministic output.

PostgreSQL is the documented production target
(`psycopg[binary]` via SQLAlchemy). The connector was verified for real
against SQLite in this session (16 executed integration tests: real
connect, real query compilation, real ordering-uniqueness enforcement,
including the null and duplicate failure cases) — **not** verified
against a real PostgreSQL server, which was unavailable in this
environment; `tests/integration/test_database_source_postgres.py` is
written and ready, skipped until `PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES`
points at one. See `docs/adr/0040` for the full account.

## Running the API server

```bash
export PRIVACY_ENGINE_API_JOBS_ROOT=/var/lib/privacy-engine/jobs        # must already exist
export PRIVACY_ENGINE_API_AUDIT_LOG_PATH=/var/log/privacy-engine/audit.jsonl
export PRIVACY_ENGINE_API_KEY__RUNNER="a-real-secret-not-this-one"      # trigger runs, read status
export PRIVACY_ENGINE_API_KEY__AUDITOR="a-different-real-secret"        # read status + risk/override detail
poetry run uvicorn privacy_engine.api.app:create_app --factory --host 0.0.0.0 --port 8000
```

`GET /health` (liveness, no dependency checks) and `GET /ready` (Vault reachable
where needed, every domain pack under `domains_root` valid, `redaction_
benchmarks.json` loadable, every pack's HMAC key resolvable) and `GET /metrics`
(Prometheus exposition) are unauthenticated — operational/infrastructure
endpoints, not run-data endpoints. `POST /runs` (`Role.RUNNER`, rate-limited),
`GET /runs/{job_id}` (either role), and `GET /runs/{job_id}/detail`
(`Role.AUDITOR` only) require an `X-API-Key` header. There is **no** detokenise
endpoint and **no** `force`/gate-override support via the API — both stay
CLI-only; see `docs/adr/0034` for why. Full design in `docs/adr/0034`; every
endpoint listed above was exercised end to end (auth 401/403/400, sync/async
trigger, restart recovery through the real ASGI lifespan, rate-limit 429)
against a real `TestClient` instance in this session's own test suite
(`tests/integration/test_api_integration.py`).

## Dashboard

Read-only privacy-ops view over run history, risk scores, gate decisions, and the
audit log (`docs/adr/0042`). Streamlit-based, localhost by default:

```bash
export PRIVACY_ENGINE_DASHBOARD_MANIFESTS_ROOT=/var/lib/privacy-engine/manifests
export PRIVACY_ENGINE_DASHBOARD_AUDIT_LOG_PATH=/var/log/privacy-engine/audit.jsonl
poetry run streamlit run src/privacy_engine/dashboard/app.py \
  --server.address 127.0.0.1 --server.port 8501
```

That's the whole surface: it reads `manifest.py`'s `RunManifest` and `observability/
audit.py`'s `AuditEntry`, and nothing else — no `validate/`, `policy/`, `transforms/`,
`vault/`, `classify/`, or `orchestrator.py` import, and no field for a run's raw
output, raw input, or quarantine location, mechanically enforced by
`tests/architecture/test_dashboard_boundary.py`. Every number on the page is copied
from a manifest or an audit entry, never recomputed.

**Binding anywhere other than an explicit localhost alias requires
`PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN` to be set, and refuses to start otherwise** —
including if `--server.address` is left unset entirely, which Streamlit itself
resolves to "listen on all interfaces," not to localhost:

```bash
export PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN="a-real-secret-not-this-one"
poetry run streamlit run src/privacy_engine/dashboard/app.py --server.address 0.0.0.0
# then: http://<host>:8501/?token=a-real-secret-not-this-one
```

No token, or the wrong one, shows "Unauthorized" and renders no data — verified
directly (`tests/integration/test_dashboard_app.py`, via Streamlit's own `AppTest`
harness) that the unauthorized page never receives the run data, not just that an
error message appears somewhere on top of it.

## Docker

```bash
docker build --target runtime -t privacy-engine .
docker run --rm -p 8000:8000 \
  -e PRIVACY_ENGINE_API_KEY__RUNNER=... -e PRIVACY_ENGINE_API_KEY__AUDITOR=... \
  -v /var/lib/privacy-engine/jobs:/app/jobs -v /var/log/privacy-engine:/app/audit \
  -e PRIVACY_ENGINE_API_JOBS_ROOT=/app/jobs -e PRIVACY_ENGINE_API_AUDIT_LOG_PATH=/app/audit/audit.jsonl \
  privacy-engine
./scripts/verify_docker_image.sh   # PHASE_6_PLAN.md section 6.3's image verification
```

Multi-stage (`builder` → `runtime` → `verify`), non-root, no secret ever baked
into a layer, three domain packs baked in (`insurance`, `hr`, `healthcare` —
`tokenisation_demo` deliberately excluded so `/ready` doesn't require Vault by
default; mount a volume over `/app/domains` and set `PRIVACY_ENGINE_API_DOMAINS_ROOT`
for a custom pack set).

**Verified for real**, against a real Docker engine (Rancher Desktop,
`linux/arm64`) — and the first real run found a genuine bug: the image built
successfully but the shipped container could not start at all (`exec
/app/.venv/bin/uvicorn: no such file or directory`), caused by a `WORKDIR`
mismatch between the `builder` and `runtime` stages that broke every Poetry
console-script's baked-in shebang path. Fixed (`docs/adr/0035` §0 has the full
root-cause account) and re-verified: `./scripts/verify_docker_image.sh` exits 0
(non-root confirmed, spaCy model label present, no secret pre-set, golden
pipeline byte-identical inside the container), and the actual shipped `CMD` —
no override — starts uvicorn cleanly: `GET /health` → `200 {"status":"ok"}`,
`GET /ready` → `200 {"status":"ready","reasons":[]}`, `GET /metrics` serving
real Prometheus exposition.

**Deploying to Amazon ECS on Fargate** (serverless — no EC2 instances to manage): see
[`deploy/ecs/`](./deploy/ecs/) for the task definition, IAM policies, and full setup
walkthrough. Written to spec and its exact container health-check command verified
against a real running container; the artifacts themselves have not been deployed to a
real ECS cluster — see that directory's own README for exactly what remains
unconfirmed.

**Releasing a new version:** bump `version` in `pyproject.toml`, commit, then push a
matching tag —
```bash
git tag v1.0.0 && git push origin v1.0.0
```
`.github/workflows/release.yml` builds, verifies (`scripts/verify_docker_image.sh`),
scans (trivy, same CRITICAL/HIGH policy as CI), and — only if every prior step
passes — publishes `ghcr.io/<owner>/<repo>:v1.0.0` and `:latest`. The tag must match
`pyproject.toml`'s version exactly or the workflow fails before building anything
(`docs/adr/0046`). Single-architecture (`linux/amd64`) for now — see that ADR for why
multi-arch is a stated follow-up, not silently missing.

## Observability

Structured JSON logs (`observability/logging.py`) carry `run_id` via
`bound_run_id()` — concurrency-safe under a reused thread pool
(`loop.run_in_executor`), verified under real thread-pool reuse, not merely
reasoned about (`docs/adr/0032`). Prometheus metrics
(`observability/metrics.py`, scraped at `/metrics`) are label-restricted to a
closed, mechanically-enforced allowlist (`docs/adr/0031`) — `run_id` and every
raw value are structurally excluded, never merely avoided by convention. The
append-only audit trail (`observability/audit.py`, one JSONL file, one shared
envelope) records three event types — `run_completed`, `detokenisation`,
`erasure` — each referencing rather than duplicating the run manifest
(`docs/adr/0030`).

## Known limitations (Phase 5)

Phase 5's roadmap (`PHASE_5_PLAN.md` §4) is complete: `reversible_encrypt`
(per-subject Vault transit keys, `docs/adr/0025`), erasure (`erase-subject`,
crypto-shredding via `trim` — verified genuinely permanent and backup-surviving
against a real Vault; the CLI command itself landed in Step 8, `docs/adr/0038`,
after the runbook surfaced it was missing), audit-logged detokenisation
(`docs/adr/0028`), key rotation, and the golden tokenisation pack (`docs/adr/0029`)
are all built and tested against a real Vault. The one gap left
inside this phase's own scope: `detokenise` takes explicit ciphertext the caller
already has rather than locating a subject's rows within a previously-written output
file — a genuinely separate, larger feature (matching a subject across a file whose
identifier column may itself be pseudonymised or generalised) `PHASE_5_PLAN.md` never
specified and this phase does not attempt.

## Known limitations (Phase 6)

Phase 6's roadmap (`PHASE_6_PLAN.md` §6) is complete. **The Docker artefacts were
initially built and shipped without ever being run** — no `docker`/`podman`/
`nerdctl` was available in the environment Phase 6 was built in — and once a real
Docker engine became available (Rancher Desktop, Phase 7), the first real build
and run found a genuine bug the build step itself could not catch: a `WORKDIR`
mismatch between the `builder` and `runtime` stages left the shipped image
unable to start at all. Fixed and re-verified end to end — see `docs/adr/0035`
§0 for the full root-cause account and the Docker section above for the
confirmed, working result. The CI workflow's `docker` job was never run against
this fix in this environment (no GitHub Actions access here); its first real run
on a GitHub Actions runner remains the actual verification of the CI pipeline
itself, though the image and the bug it built are now confirmed independently.

The in-process rate limiter (`api/rate_limit.py`) is a single-instance abuse
dampener, not a distributed control — behind N replicas the effective ceiling is
N times the configured limit, and a restart resets every bucket to full
(`docs/adr/0034`). `FileJobStore`'s restart recovery coordinates concurrent
calls within one process; it does not coordinate multiple processes sharing one
`jobs_root` directory — multi-instance deployment is out of scope for this phase
(`docs/adr/0033`; `PHASE_6_PLAN.md` §6.2 deferred Helm/multi-instance orchestration
to Phase 7, but `PHASE_7_PLAN.md` did not scope it either — Phase 7 is the roadmap's
last phase (§8), so this remains a genuinely open gap with no phase currently
assigned to it, stated here rather than left implicitly "someday"). The subject-key
naming-scheme version guard
(`docs/adr/0037`) protects against a *declared* scheme mismatch; it cannot
detect a declaration that was never verified against Vault's actual key
population in the first place — `docs/RUNBOOK.md`'s rollback procedure states
the operational step that closes that remaining gap.

Free-text redaction (Phase 4) exists (`redact_free_text`, NER via Presidio/spaCy plus
pack-declared structured-identifier recognizers — see `TRANSFORM_COVERAGE.md` §7 and
`docs/adr/0021`–`0023`) but is not a zero-miss guarantee: recall is measured, not
assumed, and gated by `min_redaction_recall` against a committed benchmark artifact,
never by a runtime measurement (there is no ground truth in production text). No
ladder escalation (deferred by design, `docs/adr/0020` — a policy's transforms are
applied exactly as configured; the gate blocks an insufficiently-private release
rather than automatically remediating it). l-diversity (`docs/adr/0041`) closes the
homogeneity-attack gap k-anonymity alone leaves open — a quasi-identifier group can be
large enough to satisfy `k` while every member shares the same sensitive value; the
`l_diversity` check measures the distinct sensitive-attribute combinations per group and
scores the rate of rows in groups below the configured `l`. No t-closeness check exists
yet, and jurisdiction-specific extensions are deferred to a named Phase 8. The composite
otherwise measures quasi-identifier *linkage* risk plus attribute diversity, not attribute
disclosure generally — a released direct identifier is recorded but never scored, see
`direct_identifiers_released` above. Nested/composite values, one-to-many relations, and
value sequences remain unsupported and fail closed — see `TRANSFORM_COVERAGE.md`. See
`docs/adr/` for the decisions behind each of these.

## Known limitations (Phase 7)

**SDV was not built.** `PHASE_7_PLAN.md` section 1.2 named it explicitly optional --
"if SDV's evaluation turns out larger than expected, cut it" -- and it was cut before
implementation, by choice, not by running out of time. Non-prod synthetic data
generation ships as Faker only (`generate-synthetic`, above): non-personal by
construction, with no learned-distribution memorisation risk to evaluate. A generative
model trained on real data (SDV or otherwise) remains personal data until measured,
and this engine has no capability today that measures it -- do not add one without
also building section 1.1's exact-match leakage scan plus a Phase-3-gate run against
the synthetic output first, in the same commit, not after.

**The database source connector's Postgres target is written but not run against a
real Postgres** in this session's environment (no `psql`/`postgres`/`brew` available,
and no Postgres container image was pulled once Docker became available either) --
the same class of gap Docker itself had until a real engine arrived (see above).
`tests/integration/test_database_source_postgres.py` exists and is skip-gated on
`PRIVACY_ENGINE_DATABASE_URL__TEST_POSTGRES`; a real Postgres run -- for example
`docker run -e POSTGRES_PASSWORD=... -p 5432:5432 postgres`, now genuinely available
-- is the actual verification, not the SQLite suite that stood in for it
(`docs/adr/0040`).

**The dashboard has one shared access token, not per-user identity.** A leaked token
grants every viewer the same read access to the whole run history and audit log --
there is no way to revoke one viewer's access without rotating the token for everyone,
and no per-user audit trail of *who* viewed what (`docs/adr/0042`). Acceptable for a
single operations team sharing one deployment; not a substitute for real
authentication if the dashboard is ever exposed beyond that.

**Multi-instance orchestration remains unsolved with no phase currently assigned to
it** -- see the Phase 6 limitations above; Phase 7 did not scope this either, and
Phase 8 (below) is scoped to jurisdictions, not infrastructure.

## Project status: the permanent gates

Phase 7 is the roadmap's last phase (`PHASE_7_PLAN.md` section 8) -- after it, there
is no further phase to defer anything to, so this is the standing state that must hold
indefinitely, not just until the next phase starts. These checks run on every push
(`.github/workflows/ci.yml`) and must stay green forever:

| Gate | Catches |
|---|---|
| Architecture test -- domain terms | a domain-specific name, pattern, or threshold under `core/`, `transforms/`, `validate/`, `io/`, `policy/` |
| Architecture test -- claim vocabulary | an unreviewed absolute privacy claim in any engine-authored surface |
| Architecture test -- metric labels | a field value or unbounded cardinality in a metric label |
| Architecture test -- API response fields | a data-bearing field on an API response model |
| Architecture test -- dashboard boundary | privacy logic in the dashboard (imports), or the dashboard reading raw run data (paths) |
| Coverage >=90% on six packages | a silent defect where it becomes a disclosure |
| Two-run golden byte-identity check | non-determinism -- run 1 and run 2 must be byte-identical, and both must match the committed golden artefact |
| Pre-gate and post-write leakage scans | a planted value surviving redaction, or reaching a sink/manifest/log at all |
| `min_redaction_recall` + benchmark lookup | an unbenchmarked model silently shipping |
| Convergent-mode startup check | a determinism claim silently becoming false |
| Key-scheme version guard | an erasure claim silently becoming false after a rollback |

The evidence artefacts behind these gates -- `TRANSFORM_COVERAGE.md`,
`redaction_benchmarks.json`, `docs/spikes/0001`, the golden manifests -- must stay
regenerable by committed code, never hand-edited.

**The one-line summary of the whole project's discipline, and the thing that made
every phase of it work:** *the engine states what it measured, never what it did not.*

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE). Dependencies keep
their own licenses, listed in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).
