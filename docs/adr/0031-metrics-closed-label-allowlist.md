# 0031 — Prometheus metrics: instruments, and the mechanically-enforced closed label set

## Context

`PHASE_6_PLAN.md` §1.3 identifies a leak surface distinct from every one
this project has audited so far: "every artefact this project has audited
for leakage — manifest, logs, output, reports — is a file you control and
can delete. A Prometheus time series is scraped, federated, replicated
into long-term storage, and retained on someone else's retention policy. A
value that reaches a metric label is out, permanently, in systems the
engine has no access to." §4 names the six required instruments and their
label sets; the rule governing every one of them is §1.3's: "every metric
label is drawn from a closed, declared set... never a field value, never
`run_id`, never a subject identifier," "enforce it mechanically."

Three design questions needed resolving beyond the plan's own table:
where the recording logic lives, how "failure" gets classified across two
structurally different code paths (an exception vs. a normal BLOCK
return), and how the closed-set rule gets checked without relying on a
developer remembering it.

## Decision 1 — `.labels()` is called from exactly two functions

`observability/metrics.py` defines the six instruments (`runs_total`,
`records_in_total`, `records_out_total`, `suppression_rate`,
`composite_risk_score`, `failures_total`) plus a seventh the plan's table
implies but doesn't name explicitly (`quarantined_values_total`, `PHASE_6_PLAN.md`
§4's brief: "quarantined values"). Every `.labels(...)` call in the
codebase lives inside exactly two functions: `record_run_outcome(manifest)`
and `record_failure(*, domain_pack, failure_kind)`. No other module ever
calls `.labels()` directly.

This is the practical form of §6.4's rule ("metric labels are passed
explicitly, never read from contextvars... a wrong label is permanent in a
way a wrong log line is not"): centralising every label-producing call
site means the "what can a label actually be" question has one answer,
enforced by two functions' own signatures, not one answer per caller that
could each independently get it wrong. `record_run_outcome` takes a
`RunManifest` and reads every label from its already-validated fields
(`domain_pack`, `gate_decision.value`, `outcome.action`); `record_failure`
takes a `FailureKind` `Literal["systemic", "quarantine_rate", "gate_block"]`
— not a bare `str` — so passing an arbitrary label value is a type error,
not a runtime possibility.

## Decision 2 — `domain_pack` satisfies "closed set" without being an enum

`gate_decision`, `failure_kind`, and `action` are genuinely closed at the
type level (a `GateDecision`/`Literal`/registry-key value each). `domain_pack`
is not — new domain packs can be added without a code change, per
`CLAUDE.md` §2's domain-agnosticism principle. It still satisfies §1.3's
rule: cardinality is bounded by however many packs a *deployment* has
configured (low, stable, operator infrastructure, not user data), and it
is sourced only from `RunManifest.domain_pack` — already validated at
startup (`config/settings.py`'s `_validate_domain_pack_exists`) — never
from a raw field value or anything an untrusted caller controls. "Closed
set" in §1.3's sense means *bounded and non-PII*, not *literally a
hardcoded enum*; `domain_pack` meets the former even though it is a plain
`str`.

## Decision 3 — failure classification spans two code paths, in the caller, not the orchestrator

A gate `BLOCK` decision (`PHASE_3_PLAN.md`'s own design) is not an
exception — `run_pipeline()` returns normally with
`manifest.gate_decision == GateDecision.BLOCK`. A systemic failure or a
quarantine-rate breach *is* an exception. `failures_total`'s three values
therefore cannot all be recorded from one code shape:

- **`gate_block`**: recorded inside `record_run_outcome` itself, the
  moment it sees `manifest.gate_decision.value == "block"` — no separate
  call needed at the orchestrator boundary, since the manifest already
  carries everything required.
- **`systemic` / `quarantine_rate`**: recorded by the *caller* (`cli.py`'s
  `run_cmd`, and any future caller such as Step 5's FastAPI endpoint) from
  its existing `except PrivacyEngineError` block, classified by
  `failure_kind_for(exc)`. `QuarantineRateExceededError` is itself a
  `SystemicError` subclass (`core/errors.py`) but gets its own label;
  every other `SystemicError` buckets as `"systemic"`.

**Deliberately not caught inside `run_pipeline()`.** Adding a try/except
around the whole function just to record a metric would be exactly the
kind of broad catch `CLAUDE.md` §10 forbids ("never catch broadly to make
something work") and would risk quietly downgrading a systemic abort into
something that looks handled. The classification logic
(`failure_kind_for`) is centralised in `observability/metrics.py` so a
future caller doesn't have to re-derive "which SystemicError subclass maps
to which label" independently — but the *catching* stays at each caller's
own boundary, unchanged from how `PrivacyEngineError` was already handled
before this phase.

## Decision 4 — mechanical enforcement via a dedicated registry, not the global default

`observability/metrics.py` registers every instrument against its own
`CollectorRegistry()`, not `prometheus_client`'s implicit global default.
`tests/architecture/test_metric_label_allowlist.py` inspects that
registry's collectors directly (`_labelnames`) and asserts every label
name is in a four-item allowlist (`domain_pack`, `gate_decision`,
`failure_kind`, `action`) plus a denylist substring check
(`run_id`/`subject`/`value`/`token`/`field_value`) as a second, independent
line of defence — the same "banned-terms scan, claim-vocabulary scan"
mechanical-enforcement pattern `CLAUDE.md` §2 already established
("rules that depend on someone noticing get violated in month three"),
applied to a leak surface with no undo.

**Verified the test actually catches an unsafe label**, not merely that it
passes today: registering a throwaway `Counter` with a `run_id` label
against the same registry and re-running the inspection logic surfaced it
immediately, confirmed before trusting the test.

Inspecting `_labelnames` (a private `prometheus_client` attribute) rather
than `.collect()`'d samples is deliberate: `prometheus_client` only
exposes label names publicly via a `Sample`, which does not exist until a
label combination has actually been *observed* — this test must catch an
unsafe label on a metric nobody has recorded to yet, not only ones already
exercised elsewhere in the suite, or a newly-added, never-yet-called
metric with a bad label would silently pass CI until the first real
scrape.

## Consequences

- `record_run_outcome` also implicitly covers `runs_total`'s
  `gate_decision="block"`/`"hold"` values — the same information appears
  both as a `runs_total` label value and, for `block` specifically, as a
  `failures_total{failure_kind="gate_block"}` increment. Not a
  duplication: §4's own reasoning for the suppression-rate histogram
  applies equally here ("a distribution... answers a different question")
  — `runs_total` answers "how many runs, by outcome," `failures_total`
  answers "how many runs needed a human's attention, and why."
- `pyproject.toml` gains `prometheus_client` (`^0.26.0`) as a runtime
  dependency — justification: the brief names it explicitly
  (`PHASE_6_PLAN.md`'s own "Build:" line), it is the de facto standard
  Python client for the metrics format Kubernetes/Prometheus tooling
  expects, and it ships its own `py.typed` marker (no stub package
  needed, unlike `hvac`/`presidio`/`spacy`).
- Step 5 (FastAPI) will expose `generate_latest(REGISTRY)` at a `/metrics`
  endpoint against this same dedicated registry — nothing about this
  step's design needs to change for that; the registry already exists and
  is already the right shape to render.

## Alternatives considered

- **The global default `CollectorRegistry`.** Rejected — could silently
  pick up a metric some unrelated dependency registers at import time,
  making the allowlist test's coverage non-deterministic across
  environments; a dedicated registry keeps the test's universe exactly
  "this project's own metrics," nothing more.
- **Recording `failures_total{failure_kind="systemic"}` from inside
  `run_pipeline()`'s own exception paths**, so every caller gets it for
  free. Rejected per Decision 3 — would require a blanket try/except
  around the orchestrator's whole body, the exact anti-pattern `CLAUDE.md`
  §10 warns against, for a benefit (one fewer line per caller) far smaller
  than the risk of a systemic failure being caught somewhere it shouldn't.
- **A `str` parameter for `failure_kind` instead of a `Literal`.**
  Rejected — the whole point of Decision 1 is that a label value should be
  a type-level guarantee wherever practical, not merely a runtime
  convention a caller is trusted to follow correctly.
