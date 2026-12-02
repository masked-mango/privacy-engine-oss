# 0034 — FastAPI surface: two roles, no detokenise, no force, sync/async trigger

## Context

`PHASE_6_PLAN.md` §2 / step 5 asks for a FastAPI service that can trigger
runs and query status, "authenticated and authorised from the first
commit," never returning raw data or a detokenised value. §6.5 leaves four
decisions open, three of which land on this step: rate-limit location
(decision 2), whether the claim-vocabulary scan extends to API/metric text
(decision 3), and whether a sync `?wait=true` trigger mode exists
(decision 4). This ADR records all of them, plus the design questions the
plan states but doesn't answer directly: what the two required roles
actually are, why `force`/gate-override has no place in a trigger request,
and how a status/detail response stays structurally incapable of leaking
data per §2.1.

## Decision 1 — two roles, split by what they can see, not just by name

`Role.RUNNER` can trigger a run and read its basic status.
`Role.AUDITOR` can read basic status and full risk/override detail, but
cannot trigger anything. Real separation, not two names for one privilege
set: a leaked RUNNER key cannot read risk detail; a leaked AUDITOR key
cannot start new runs. `api/auth.py`'s `require_role(*allowed, ...)`
distinguishes authentication (401 — the key matches no configured role)
from authorisation (403 — the key is valid, for the wrong role), and
`resolve_all_api_keys()` refuses to start if the two roles share a key,
since a shared key would silently collapse this separation by
misconfiguration rather than by design.

## Decision 2 — `force`/gate-override is absent from `POST /runs`

The brief never says the API must support an override, and one specific
reason rules it out rather than merely "not asked for": `--force` requires
an identified human operator (`GateOverrideRefusedError`'s existing
discipline — never `$USER`, never a fallback identity, always
`PRIVACY_ENGINE_OPERATOR`). A per-role API key authenticates a *role*, not
a *person* — "the RUNNER key" is not an identity an auditor could later
hold accountable for a specific override decision the way
`PRIVACY_ENGINE_OPERATOR=alice` is. Force stays a CLI operation.

## Decision 3 — no detokenise endpoint (restated, unchanged from Phase 5)

`PHASE_5_PLAN.md`/`PHASE_6_PLAN.md` §2.2 already decided this: detokenise
requires `PRIVACY_ENGINE_OPERATOR` and is audited by
`observability/audit.py`'s `detokenisation` event. Nothing about Step 5
revisits it — restated here because an HTTP endpoint returning plaintext
turns a compromised token into a bulk re-identification tool, and that
risk doesn't shrink just because roles now exist.

## Decision 4 — response models: name allowlist AND type allowlist

§2.1's "structurally incapable, not merely careful" is enforced by
`tests/architecture/test_api_response_allowlist.py` two ways: every field
name on a `*Response` class in `api/schemas.py` must be in a closed
allowlist, and every field's *type* must be one of a small set of
permitted shapes (scalar, datetime/date, a known enum, or `list[str]`) —
never a dict, bytes, a nested model, or a `Path`. The type check is the
one that actually delivers "structural": a name-only allowlist could still
be defeated by an innocently-named, badly-typed field (`detail: dict[str,
Any]`). `RunStatusResponse`/`RunDetailResponse` never carry a filesystem
path — a job's manifest location lives only on the internal `JobRecord`
(`docs/adr/0033`), read server-side to build the response, never echoed
back.

## Decision 5 — job status vs. gate decision: SUCCEEDED means "produced a manifest," not "approved"

A job is `SUCCEEDED` whenever `run_pipeline()` returns without raising —
APPROVE, HOLD, and BLOCK gate decisions all count, matching
`cli.py`'s own treatment (a BLOCK is not a CLI failure). `FAILED` is
reserved for the two exception-raised outcomes (systemic,
quarantine-rate), mirrored via `failure_kind_for()` exactly as
`cli.py`'s `run_cmd` already does. A BLOCKed run is fully visible through
`GET /runs/{id}` (`gate_decision: "block"`) — the caller learns the
release was correctly refused, not that the job itself failed.

## Decision 6 — §6.5 decision 4: sync `?wait=true` exists

`POST /runs?wait=true` awaits the background execution before responding
and returns the terminal `RunStatusResponse` directly — genuinely useful
for small datasets and, per the plan's own framing, makes the acceptance
demo ("a run triggered via API, visible in metrics, traceable in the
audit log") materially simpler to walk through. The default (`wait=false`)
returns 202 immediately with a `PENDING`/`RUNNING` status; both modes run
through the identical `_execute_run()` function and the identical
`loop.run_in_executor()` mechanism `docs/adr/0032` hardened — `wait=true`
only changes whether the handler `await`s the future before responding.

## Decision 7 — §6.5 decision 2: in-process rate limiting, stated limitation and all

`api/rate_limit.py`'s `TokenBucket` is in-process, applied only to
`POST /runs` (the one endpoint that spends real resources). The
limitation is stated in the module's own docstring, not only in the
eventual runbook: behind N replicas the effective ceiling is N times the
configured limit, and a restart resets every bucket to full. This is an
abuse dampener for a single instance, not a distributed control — the
correct control is at the ingress, explicitly out of scope for this
codebase. No new dependency: a role-keyed token bucket is under 40 lines,
cheaper to justify than pulling in `slowapi` for a problem this size
(`CLAUDE.md` §7).

The rate-limit dependency takes the *same* `require_role(...)`-produced
callable the route's own authz dependency uses, not a fresh API-key read
— FastAPI deduplicates a dependency by callable identity within one
request, so the key is validated once per request, not twice.

## Decision 8 — §6.5 decision 3: the claim-vocabulary scan already covers this surface

`tests/architecture/test_claim_vocabulary.py`'s `SCANNED_DIRS` is
`src/privacy_engine` — recursive, whole-tree. Every string literal in
`api/schemas.py` (a `Field` description), `api/app.py`, and
`observability/metrics.py` (a metric's HELP text) is already inside that
scan; nothing needed to change for this decision to already be true.
Verified: `pytest tests/architecture/test_claim_vocabulary.py` passes
today with these modules present.

## Decision 9 — `/health`, `/ready`, `/metrics` are unauthenticated

The brief's authn/authz requirement reads as aimed at endpoints that
trigger or reveal run data — a liveness probe, a readiness probe, and a
Prometheus scrape target carry no per-run data and trigger nothing. Adding
auth to them would also complicate the exact infrastructure integrations
(Kubernetes probes, Prometheus scrape configs) that expect to hit them
unauthenticated by convention. `/ready`'s checks
(`api/readiness.py::check_readiness`) reuse
`orchestrator.validate_domain_pack_startup()` — the same function a real
run's own startup validation calls (`docs/adr/0033`'s "one function, not a
second drift-prone copy" instinct, applied here for the identical reason)
— iterating every domain pack under `domains_root` except `_base`.

## Decision 10 — `_domain_pack_looks_configured`: a cheap pre-check, not the full validation, twice

`POST /runs` rejects an unknown `domain_pack` with 400 before creating a
job record, using a filesystem-only check (does
`<domains_root>/<pack>/taxonomy.yaml` exist) — not the full
`validate_domain_pack_startup()`, which would double a real Vault round
trip for any pack using `reversible_encrypt`. The full validation still
runs exactly once, inside the background execution itself, so a pack that
passes the cheap check but fails deeper validation (a malformed policy, an
unresolvable HMAC key) still reports `FAILED` through the normal job
lifecycle — the pre-check only catches the common typo case fast; it is
not a substitute for real validation.

## Consequences

- `orchestrator.py` gained `validate_domain_pack_startup()` +
  `DomainPackStartupContext` (extracted from `_run_pipeline`'s own steps
  1/1a, `docs/adr/0033`'s pattern extended here) specifically so
  `/ready` and a real run share one validation path — verified
  behaviour-preserving (all 44 `test_orchestrator.py` tests, unchanged
  bodies, still pass).
- `manifest.py` gained `read_manifest()`, the read-side counterpart to
  `write_manifest_atomically()` — `GET /runs/{id}` and `.../detail` read
  a run's manifest through `JobRecord.manifest_path` rather than
  duplicating manifest fields onto the job record (`docs/adr/0033`'s
  "reference, don't duplicate" rule, applied a second time).
- `fastapi` (`^0.141.1`) and `uvicorn` (`^0.52.3`) are new runtime
  dependencies — justification: the brief names FastAPI explicitly
  ("Build:" line), and it is the de facto standard ASGI framework for
  this class of service.
- `pyproject.toml` gained two scoped `per-file-ignores` for ruff's B008
  (function call in a default argument): `api/app.py` and
  `api/rate_limit.py` both use FastAPI's canonical `Depends(...)`
  parameter-default pattern, which B008 flags as a false positive for
  this specific, well-known idiom.
- `api/` is NOT added to the locked coverage-gate command
  (`PHASE_6_PLAN.md` §6.1's six packages, threshold unchanged) — that
  command is stated explicitly in the plan and reserved for the packages
  it names. `api/` has its own thorough suite instead (98% line coverage
  measured directly), verified separately.

## Alternatives considered

- **A single role.** Rejected outright — the brief requires "at least two
  roles from day one," and a single role would be authentication without
  authorisation, exactly what the brief calls out as insufficient.
- **Detokenise-via-API with strict scoping (e.g., one row at a time,
  audit-logged).** Rejected per Decision 3 and `PHASE_6_PLAN.md` §2.2's
  own reasoning: any HTTP path to plaintext is a bulk re-identification
  tool once a token is compromised, regardless of how the endpoint is
  scoped.
- **Rate limiting per API key value instead of per resolved Role.**
  Equivalent in this design (one key per role today), but keying by Role
  is the right level of indirection if a future revision allows multiple
  keys per role — the bucket's semantics ("how many trigger calls has
  this role's traffic made") stay meaningful either way.
- **A single `RunResponse` model with all fields optional, instead of
  `RunStatusResponse` + `RunDetailResponse` as separate classes.**
  Rejected — two endpoints with two distinct, role-gated response shapes
  makes "what can a RUNNER never see" a property of the route
  registration itself (which model an endpoint declares), not a runtime
  branch inside one handler that could be gotten wrong silently.
