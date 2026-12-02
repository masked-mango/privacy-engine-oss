# 0030 — the shared audit-trail envelope, and run_completed entries

## Context

`PHASE_6_PLAN.md` §3 requires "one append-only log, one envelope, two
event types" — absorbing Phase 5's detokenisation-only audit log
(`vault/audit.py`) into an engine-wide log that also records
`run_completed` events, "so an auditor reconstructing a timeline" never
has to join two differently-shaped files by hand. `vault/audit.py`'s own
docstring had already committed to this: "Phase 6 absorbs this file's
format rather than replacing it."

Four design questions were genuinely open: what the shared envelope looks
like, where it lives, how a `run_completed` entry avoids duplicating the
manifest, and whether wiring it into `run_pipeline()` should be mandatory
or opt-in at this step.

## Decision 1 — the envelope shape

`observability/audit.py` (moved from `vault/`, since the log now spans
more than Vault-specific events — see Decision 2) defines one envelope
with two typed variants:

```
{event_type, recorded_at, run_id, operator, payload: {...}}
```

`event_type` is `"run_completed"` or `"detokenisation"`. `run_id` is the
run's id for `run_completed`, always `None` for `detokenisation` (a DSAR
request isn't tied to one run — it may reference ciphertext from any past
run). `operator` is `None` for an ordinary `run_completed` entry and the
overriding operator's identity when `--force` changed the outcome
(Decision 3); it is always set, never `None`, for `detokenisation`
(`PHASE_5_PLAN.md` §1.3's pre-existing requirement, unchanged). `payload`
carries the event-specific detail: `RunCompletedPayload` or
`DetokenisationPayload`.

**Format absorbed, not byte-identical.** The old flat
`DetokenisationAuditEntry` (`subject_key_name`, `field_name`, `operator`,
`ciphertext_count`, `requested_at`) becomes the new envelope's
`operator` (promoted to the shared envelope level) plus a
`DetokenisationPayload` carrying the other three fields, with
`requested_at` renamed `recorded_at` for consistency with the
`run_completed` side. Every field's *meaning* survives; the *shape*
changes from flat to enveloped, which is what "absorbs the format rather
than replacing it" meant in context — the alternative (keeping two
differently-shaped log files, one Vault-only and one general) is exactly
what §3 rejects.

## Decision 2 — the log moves to `observability/`

`vault/audit.py` is deleted; its logic is now `observability/audit.py`.
`vault/detokenise.py` imports the shared writer instead of owning its
own. This is not a rename for its own sake: the log is no longer
Vault-specific (a `run_completed` entry has nothing to do with Vault),
and `observability/` — "logging, metrics — import-safe, no business
logic" (`CLAUDE.md` §5) — is where a generic, engine-wide record
belongs. The envelope mechanism itself (JSON-line append, two typed
variants) is exactly that: import-safe infrastructure, not business
logic. `vault/detokenise.py` still owns the *business* decision of what
goes into a `DetokenisationPayload` and when the operator-identity check
fires; it just writes through the shared, moved mechanism.

## Decision 3 — a `run_completed` entry references the manifest, never duplicates it

The manifest (`manifest.py`) is the *per-run artefact* that travels with
the data — one file, one run, replaced-atomically. The audit log is the
*cross-run, append-only record* that stays with the engine — one growing
file, every run, entries never rewritten. `RunCompletedPayload` therefore
carries only: `domain_pack`, `gate_decision`, `risk_level`,
`input_row_count`, `output_row_count`, `started_at`, `finished_at` — a
compact summary, not column outcomes, check results, or resolved config.
An auditor who needs that detail joins on `run_id` against the manifest
the same run already wrote.

**Deliberately no filesystem path in the payload.** A manifest path is
deployment topology (where this instance happened to write it), not a
stable identifier — the same instinct `PHASE_6_PLAN.md` §2.1 states for
API response models ("never an internal filesystem path... it discloses
internal layout, mount points and deployment topology"), applied here
too even though the audit log is an operator-only artefact, not an HTTP
response: `run_id` is already the correct join key regardless of where a
given deployment archives manifests, and stays valid if that archival
location ever changes.

**The operator field records a gate override, not every run.**
`CLAUDE.md` §1 rule 7's gate is the control on every run; `PHASE_5_PLAN.md`
§1.3's operator-identity requirement was written for `--force` and for
detokenisation specifically, not for completing an ordinary run. An
overridden run's `operator` is set from `manifest.gate_override.operator`
— the same identity already recorded on the manifest, now also visible in
the cross-run log without requiring a join for that one fact. An
ordinary, non-overridden run's `operator` is `None`.

**Entries exist iff a manifest exists.** `run_pipeline()` writes the
`run_completed` entry immediately after `write_manifest_atomically()`
succeeds, covering APPROVE, HOLD, and BLOCK alike (a blocked run is
exactly the run an auditor most needs visibility into, `docs/adr/0019`'s
same reasoning). A run that aborts before any manifest is written
(systemic failure, quarantine-rate-exceeded) gets no audit entry either —
enforced structurally, not by a try/except, since the write call sits
after every point such a failure would already have raised past. The two
artefacts' presence is therefore always correlated, never allowed to
drift (`PHASE_6_PLAN.md` §3: "Overlapping fields are fine; divergent ones
are a bug").

## Decision 4 — opt-in for this step, not yet mandatory

`run_pipeline()` gains `audit_log_destination: Path | None = None`; when
`None` (the default), no `run_completed` entry is written at all.
`Settings` gains a matching `audit_log_path: Path | None = None` field,
exposed as `--audit-log-path` on the `run` CLI command — with no
auto-derived default the way `manifest_path` has one, because the audit
log is one shared, cross-run file per deployment, not a per-invocation
artefact; there is no sensible per-run default path the way
`<output_path>.manifest.json` is for the manifest.

This is a deliberately incremental choice, not a final one. Making the
parameter *required* would touch all 39 existing `run_pipeline()` call
sites (mostly `tests/unit/test_orchestrator.py`, which exercises the
orchestrator's own logic and has no need to assert on audit-log
behaviour in every case) for a guarantee this step doesn't yet need to
provide: nothing external depends on the CLI unconditionally producing an
audit trail today. The mandatory guarantee belongs at the surface
`PHASE_6_PLAN.md`'s acceptance criteria actually cares about —
Step 5's FastAPI server, which will resolve a real `audit_log_path` once
at startup and never allow it to be unset, the same way `PRIVACY_ENGINE_OPERATOR`
has no CLI-flag substitute (`--force` can't be scripted around its
identity requirement) and `manifest_destination` has never been optional
on `run_pipeline()` itself. Revisit-when: the day a caller needs "every
run through this surface is guaranteed audited," that surface passes a
concrete path, not `None` — which the CLI already demonstrates is
possible without a signature change.

## Consequences

- `tests/unit/test_vault_audit.py` (tested the deleted flat format) is
  removed; its coverage is superseded by `tests/unit/
  test_observability_audit.py`, which tests the shared envelope directly.
- Every existing detokenisation test asserting on the old flat JSON shape
  (`entry["subject_key_name"]`, `entry["field_name"]`) was updated to the
  enveloped shape (`entry["payload"]["subject_key_name"]`,
  `entry["operator"]` at the top level) — `vault/detokenise.py`'s actual
  behaviour (audit-before-decrypt, never a raw subject id, fails closed
  on a write error) is unchanged; only the on-disk shape moved.
- `PIPELINE_VERSION`/the manifest schema are unaffected — the audit log
  is a separate artefact with its own shape, not a manifest field.
- Verified against a real dev-mode Vault, not only the fake: all 12
  detokenisation-adjacent integration tests pass unchanged in behaviour
  against the new envelope.

## Alternatives considered

- **Keeping `vault/audit.py` as a thin wrapper around the new shared
  writer**, for a smaller diff. Rejected — CLAUDE.md's own change
  discipline ("if you're certain something is unused, delete it
  completely") applies directly: nothing needs the old flat shape or the
  old import path once every call site is updated, and a wrapper that
  exists only to avoid updating callers is exactly the kind of
  backwards-compatibility shim the project's engineering practice
  section rejects.
- **A single flat model with all fields optional**, rather than an
  envelope plus two typed payloads. Rejected — every `run_completed`
  entry would carry `subject_key_name`/`ciphertext_count` fields that are
  always `None`, and vice versa, which is a worse reading experience for
  the exact audience (an auditor scanning the file) this log exists to
  serve, and loses the type-level guarantee that a `detokenisation`
  entry's payload actually has a `subject_key_name`.
- **Deriving `audit_log_path` from `output_path`, mirroring
  `manifest_path`.** Rejected per Decision 4 — would create a new,
  disconnected audit file per run instead of the single cross-run record
  §3 specifies, defeating the entire point of an append-only trail.
