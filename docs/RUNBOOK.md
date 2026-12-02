# Privacy Engine — Operational Runbook

`PHASE_6_PLAN.md` §5/§6, step 8. Six scenarios, each demonstrated below with real
command output from this session — not described in the abstract. Every scenario
names the decision that already governs it rather than inventing new behaviour.

**How this was produced.** Every code block below is real output, captured while
building this runbook: a live `poetry run privacy-engine ...` invocation, or a
short Python script exercising the exact library function a real deployment would
call, run against this repository's golden fixtures and (where noted) a real
dev-mode Vault (`vault server -dev`). Nothing here is inferred from reading the
source — where a claim could not be run and confirmed in this environment, it says
so explicitly (see Docker's own caveat in `docs/adr/0035`, which this runbook does
not repeat).

---

## 1. When the gate blocks

**Governing decision:** `PHASE_3_PLAN.md` decision 13 (manifest written, no data)
and `docs/adr/0019` (`--force` needs operator identity *and* reason; **CRITICAL is
never overridable**).

A BLOCK decision is not a bug and not a crash — it is the release gate doing its
job. The manifest is written (the run is fully auditable); the data file is not.

```bash
$ poetry run privacy-engine run \
    --domain-pack healthcare \
    --input-path tests/fixtures/golden_healthcare.csv \
    --output-path /tmp/runbook_demo/healthcare_out.parquet \
    --reference-date 2026-08-09

rows: 100 in -> 98 out
columns suppressed: 6 (blood_type, diagnosis, gender, latitude, longitude, medication)
suppress_rare: 2/100 rows affected (k=5, strategy=drop)

validation: composite_score=0.9071 risk_level=critical gate_decision=block
  k_anonymity: ok score=1.0000
  marketer_risk: ok score=0.8673
  prosecutor_risk: ok score=1.0000
  uniqueness: ok score=0.7347
output: NOT WRITTEN -- gate decision is BLOCK
manifest: /tmp/runbook_demo/healthcare_out.parquet.manifest.json

$ echo $?
2
```

Verified: process exit code `2` (the gate's own non-zero exit,
`_GATE_NOT_APPROVED_EXIT_CODE` in `cli.py`); no `healthcare_out.parquet` was
written; `healthcare_out.parquet.manifest.json` exists and records the full
validation breakdown, `gate_decision: "block"`, and `risk_level: "critical"`.

**Operator response:** a CRITICAL/BLOCK decision from a correctly-configured
policy is the engine working as designed — the release was correctly refused.
`--force` exists for a HOLD decision an operator has reviewed and can justify
(requires `PRIVACY_ENGINE_OPERATOR` and `--force-reason`, both audit-logged); it
categorically cannot override a BLOCK. If a BLOCK is unexpected, the fix is in
the domain pack's `policy.yaml` thresholds or the data itself, not in the engine.

---

## 2. Key rotation

**Governing decision:** `docs/adr/0029` — proactive hygiene, structurally distinct
from erasure: creates one new key version, never touches a version floor or trims.

```bash
$ poetry run privacy-engine rotate-subject-key \
    --domain-pack tokenisation_demo \
    --subject-id "runbook-demo-subject"

rotated: now at version 2

$ echo $?
0
```

Run against a real dev-mode Vault (`vault server -dev`), with a subject key seeded
at version 1 immediately beforehand. Confirmed: the command output states the new
version explicitly, and (separately, via `client.read_key_config`) the key's
`min_decryption_version`/`min_encryption_version` floors are unchanged — every
ciphertext already encrypted under version 1 remains fully decryptable after this
call, which is the entire point of rotation vs. erasure.

**Operator response:** run this periodically as routine hygiene (limits how much
ciphertext any one key version protects), or reactively after a suspected key
compromise that does *not* itself warrant erasing the subject. No
`PRIVACY_ENGINE_OPERATOR` is required and no audit entry is written — rotation
discloses no subject data, unlike detokenisation or erasure below.

---

## 3. DSAR / erasure

**Governing decision:** `docs/adr/0025` (crypto-shredding selected after a real
Vault spike, `docs/spikes/0001-vault-key-destruction.md`) and the §2.1 vocabulary
constraint `PHASE_5_PLAN.md` establishes: pseudonymisation is not anonymisation,
and this engine never claims otherwise.

**This command did not exist before this session.** Building this runbook section
surfaced that `erase_subject` — the tested crypto-shredding primitive — had no
operator-facing entry point at all; `docs/adr/0038` records the decision to build
`erase-subject` rather than write around the gap.

```bash
# Before erasure: the DSAR access-request command recovers the real plaintext.
$ poetry run privacy-engine detokenise \
    --domain-pack tokenisation_demo \
    --subject-id "runbook-demo-subject" \
    --field-name ssn \
    --ciphertext "vault:v2:QzgKJtuto/U/6any+Pu/Hi9woJa2/18V9DbQJtmrqEu59Lnj05Tu" \
    --audit-log-path /tmp/runbook_demo/detokenise-audit.jsonl

123-45-6789
$ echo $?
0

# Erasure -- irreversible.
$ poetry run privacy-engine erase-subject \
    --domain-pack tokenisation_demo \
    --subject-id "runbook-demo-subject" \
    --audit-log-path /tmp/runbook_demo/erasure-audit.jsonl

erased: subject-03ef746f1fe5b1252c2aec64191e2d29
$ echo $?
0

# After erasure: the identical detokenise call fails closed.
$ poetry run privacy-engine detokenise \
    --domain-pack tokenisation_demo \
    --subject-id "runbook-demo-subject" \
    --field-name ssn \
    --ciphertext "vault:v2:QzgKJtuto/U/6any+Pu/Hi9woJa2/18V9DbQJtmrqEu59Lnj05Tu" \
    --audit-log-path /tmp/runbook_demo/detokenise-audit.jsonl

error: vault operation 'decrypt_batch' failed: ciphertext or signature version
is disallowed by policy (too old), on post
http://127.0.0.1:8200/v1/transit/decrypt/subject-03ef746f1fe5b1252c2aec64191e2d29
$ echo $?
1

$ cat /tmp/runbook_demo/erasure-audit.jsonl
{"event_type":"erasure","recorded_at":"2026-08-19T03:47:54.068727Z","run_id":null,
 "operator":"i.ema","payload":{"subject_key_name":"subject-03ef746f1fe5b1252c2aec64191e2d29"}}
```

Run against real Vault, real crypto-shredding — not a mock. Confirmed: the exact
plaintext round-trips before erasure; the identical decrypt request fails with
Vault's own "ciphertext version disallowed" error afterward (Vault refusing to
decrypt below its own `min_decryption_version` floor — genuine, backup-surviving
destruction per `docs/spikes/0001`'s Q5 sequence, not merely access-controlled);
the audit entry records the derived Vault key name and operator, **never** the raw
subject id (`"runbook-demo-subject"` appears nowhere in the audit log).

**Operator response:** requires `PRIVACY_ENGINE_OPERATOR` set to an identified
individual — never `$USER` or a process-owner fallback. Every call is audited
*before* the erasure is attempted (`docs/adr/0038`), so even a call that somehow
failed partway is still on record. There is no undo. Before running this in
production, confirm `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` is set
correctly first — see §6 below; an erasure derived under the wrong naming scheme
destroys the wrong subject's key while reporting success.

---

## 4. Failure recovery

**Governing decision:** the three no-data outcomes `PHASE_5_PLAN.md` §1.2 pins by
test — gate BLOCK (manifest, no data; §1 above), quarantine-rate exceeded
(neither), systemic failure (neither). All three leave the system in a state an
operator can reason about; none leaves a partial or misleading artefact.

**Quarantine-rate exceeded** — a column's malformed-value rate crosses the
configured threshold, so the engine aborts rather than emit a dataset that is
mostly holes (`CLAUDE.md` rule 5):

```bash
$ poetry run privacy-engine run \
    --domain-pack quarantine_demo --domains-root /tmp/runbook_demo/domains \
    --input-path /tmp/runbook_demo/input.csv \
    --output-path /tmp/runbook_demo/quarantine_out.parquet \
    --reference-date 2026-08-09 --max-quarantine-rate 0.5

error: quarantine rate for 'dob' is 75.0% (3/4), exceeding threshold 50.0%
$ echo $?
1
```

Confirmed: no data file, no manifest — a systemic-class abort, not a per-value
quarantine that continues. Input: 3 of 4 `dob` values were future dates (fail
`generalise_age`'s plausibility check), a 75% rate against a 50% configured
threshold.

**Systemic failure** — a required piece of startup configuration is missing
(here: an unset HMAC key, `config/keys.py`'s `resolve_hmac_key`):

```bash
$ unset PRIVACY_ENGINE_HMAC_KEY__INSURANCE
$ poetry run privacy-engine run \
    --domain-pack insurance \
    --input-path tests/fixtures/golden_insurance.csv \
    --output-path /tmp/runbook_demo/insurance_out.parquet \
    --reference-date 2026-08-09

error: configuration error for 'PRIVACY_ENGINE_HMAC_KEY__INSURANCE':
required HMAC key for domain pack 'insurance' is not set
$ echo $?
1
```

Confirmed: no data file, no manifest — the run aborts before a single row is read.

**Gate BLOCK** is the third outcome — already demonstrated in §1 above (manifest
written, no data).

**Operator response, all three:** check `run_failed`'s structured log line
(`reason` field — never a raw value, per `CLAUDE.md` rule 1) and, if metrics are
wired (Step 5's FastAPI surface), `failures_total{failure_kind=...}` distinguishes
which of the three occurred. A quarantine-rate failure means look at the *data*;
a systemic failure means look at *configuration*; a gate BLOCK means the release
was correctly refused — three different operator responses, which is exactly why
the metric keeps them as three separate label values (`docs/adr/0031`).

---

## 5. Restart recovery

**Governing decision:** `docs/adr/0033` — a job record surviving a process
restart does not mean the run survived it; every job still `RUNNING` at startup
is unconditionally transitioned to `FAILED`, never left reporting a status that
can never become true again.

```python
>>> from pathlib import Path
>>> from privacy_engine.jobs.file_store import FileJobStore
>>>
>>> # Process 1: a job is created and marked RUNNING, then the process dies.
>>> store_before_crash = FileJobStore(Path("/tmp/runbook_demo/jobs"))
>>> store_before_crash.create(job_id="demo-job-1", domain_pack="insurance")
>>> store_before_crash.mark_running("demo-job-1")
>>> store_before_crash.get("demo-job-1").status.value
'running'
>>>
>>> # Process 2: a FRESH FileJobStore against the same directory -- simulates a restart.
>>> store_after_restart = FileJobStore(Path("/tmp/runbook_demo/jobs"))
>>> recovered = store_after_restart.recover_interrupted()
>>> [(r.job_id, r.status.value, r.failure_kind) for r in recovered]
[('demo-job-1', 'failed', 'systemic')]
>>> store_after_restart.get("demo-job-1").status.value
'failed'
```

Real output from this session (two separate `FileJobStore` instances against the
same on-disk directory — exactly what a process restart looks like from the job
store's perspective). Confirmed: the job that was `RUNNING` when the "first
process" stopped comes back as `FAILED` with `failure_kind="systemic"` once a
"new process" (the second `FileJobStore` instance) calls `recover_interrupted()`.

**Operator response:** a job recovered this way was genuinely interrupted — there
is no automatic retry (out of scope for this phase; a human decides whether to
re-trigger it, same as any other systemic failure). In a deployed FastAPI service
(Step 5), `recover_interrupted()` runs once in the app's `lifespan` startup hook,
before the process accepts new requests — verified by
`tests/integration/test_api_integration.py::test_startup_recovers_a_job_left_running_by_a_prior_process`,
which drives this through the real ASGI lifespan, not just the store directly.

**Stated limitation, not silently assumed:** this recovery mechanism coordinates
concurrent calls *within one process*; it does not coordinate multiple processes
sharing one job-store directory. Multi-instance deployment (behind a load
balancer, autoscaled) is out of scope for this phase (`docs/adr/0033`,
`PHASE_6_PLAN.md` §6.2's Helm deferral) — running more than one instance against
the same `jobs_root` is unsupported, not merely untested.

---

## 6. Rollback

**Governing decision:** `PHASE_6_PLAN.md` §5's rollback text — "the engine
refuses to start against key state it does not understand rather than
proceeding." Two halves, and the second is the dangerous one:

- **The manifest half is visible.** `pipeline_version` is `"5"`; a prior image
  emits a different shape and any consumer must gate on the version. This half
  needed no new code — the version field has existed since Phase 2
  (`docs/adr/0016`).
- **The key-state half is invisible**, and — until this session — nothing
  checked it at all. `docs/adr/0037` records the gap found while writing this
  runbook and the mechanism built to close it:
  `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION`, required exactly (not
  merely `>=`) whenever a domain pack routes to `reversible_encrypt`.

```bash
# Scenario A: operator forgot to set the variable (e.g. right after a rollback).
$ unset PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION
$ poetry run privacy-engine rotate-subject-key \
    --domain-pack tokenisation_demo --subject-id "runbook-demo-subject"

error: configuration error for 'PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION':
required when a domain pack routes to reversible_encrypt -- an operator must
declare the subject-key naming scheme version they have verified matches the
keys already present in Vault (see the runbook's rollback procedure) before
this engine will derive or look up any subject key
$ echo $?
1

# Scenario B: operator declares a version that does not match this build's actual scheme.
$ export PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION=2
$ poetry run privacy-engine rotate-subject-key \
    --domain-pack tokenisation_demo --subject-id "runbook-demo-subject"

error: configuration error for 'PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION':
declared version 2 does not match this build's actual subject-key naming scheme
version 1 -- refusing to derive or look up subject keys until this is resolved
(see the runbook's rollback procedure)
$ echo $?
1
```

Both real failures, this build's actual `SUBJECT_KEY_NAMING_SCHEME_VERSION` is
`1`. Confirmed: neither scenario reaches Vault at all — the check runs before
`resolve_vault_client()` inside `orchestrator.py`'s startup validation
(`docs/adr/0037` decision 3), so a mismatch cannot even attempt to derive or look
up a subject key.

**Operator procedure for any rollback (forward or back) touching a
`reversible_encrypt` pack:**

1. Before deploying, determine the subject-key naming scheme version the Vault
   instance's existing keys were created under (today: always `1` — this is the
   first version this scheme has ever had; a future scheme change is the event
   this procedure exists for).
2. Set `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` to that exact value on
   every instance of the image being deployed — forward or back. This is a
   deliberate, human confirmation step, never automated from the running code's
   own constant (`docs/adr/0037` decision 3: that would make the check pass
   unconditionally and defeat its purpose).
3. If the value does not match, **stop** — do not deploy. Reconcile which
   naming scheme is actually correct for the Vault instance in use before
   proceeding. Deploying anyway risks the exact failure `PHASE_6_PLAN.md` §5
   calls "the worst failure this system has": an erasure that silently destroys
   the wrong subject's key while reporting success.

**Known limitation, stated rather than hidden:** this mechanism protects against
a scheme *mismatch* being used; it cannot detect a scheme mismatch that was
never declared correctly in the first place (garbage in, garbage out — the
check verifies the operator's *declaration* is internally consistent with the
running build, not that the declaration itself is factually correct about
Vault's actual key population). The procedure above — confirm against Vault's
actual state before setting the variable, not merely copy the previous
deployment's value — is what closes that remaining gap operationally.
