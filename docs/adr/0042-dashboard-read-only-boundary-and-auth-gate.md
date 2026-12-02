# 0042 — Dashboard: mechanical read-only boundary, Streamlit's own address as the auth source

## Context

`PHASE_7_PLAN.md` §2 asks for a Streamlit privacy-ops dashboard (run history, risk
scores, decisions), stated as a principle: "a read-only view over manifests and audit
logs. It does not become a second place where privacy logic lives." §2.1–2.4 make that
principle mechanical: an import allowlist, a forbidden-data-path rule, a localhost-by-
default access gate, and claim-vocabulary coverage — each backed by "enforce this
mechanically, not by review" (`CLAUDE.md` §2).

## Decision 1 — a new `dashboard/` package, four files, no fifth

`__init__.py` (package docstring only), `settings.py` (`DashboardSettings`,
env-only, resolve-once-at-startup — mirrors `api/settings.py`'s
`ApiSettings`/`resolve_api_settings()` exactly), `auth.py` (the fail-closed
access gate), `data.py` (the only place the package touches disk),
`app.py` (the Streamlit script itself, `streamlit run
src/privacy_engine/dashboard/app.py`). No `views/`, no `components/`, no
abstraction layer beyond this — the dashboard is one page showing four
things (filters, summary metrics, run history, audit log); a page this
small does not earn a plugin architecture.

## Decision 2 — the import boundary is a text scan, not a runtime check

`tests/architecture/test_dashboard_boundary.py` scans `dashboard/*.py`'s
source text for `import`/`from` statements naming `validate`, `policy`,
`transforms`, `vault`, `classify`, or `orchestrator` (as exact module or
submodule) — the same shape as `test_no_domain_terms_in_core.py`'s
banned-term scan and `test_claim_vocabulary.py`'s claim-phrase scan, this
project's established "enforce mechanically" pattern. A runtime check
(inspecting `sys.modules` after import) would only catch what a given
test exercises; a text scan catches an unused, never-triggered import
too — the exact "harmless-looking" case §2.1 warns about.

## Decision 3 — the forbidden-path rule is enforced the same way, with the same marker escape

`FORBIDDEN_PATH_TERMS = ["output_path", "input_path", "quarantine"]`,
scanned identically, with `# noqa: dashboard-boundary` as the reviewed-
line marker (mirroring `# noqa: claim-reviewed`) — needed immediately,
because explaining the boundary in a docstring legitimately has to name
the forbidden terms once. `DashboardSettings` has no field for any of
them at all (Decision 5) — the scan is defense in depth on top of a
model that structurally cannot hold one, not the only guard.

## Decision 4 — `DashboardSettings` has two fields, not three

`manifests_root` and `audit_log_path` — nothing else was added by this
phase's own account of what the dashboard needs. A `bind_host` field was
drafted, then deleted; see Decision 6 for why.

## Decision 5 — `list_manifests`/`read_audit_entries` fail loudly on a malformed file

`data.py`'s `list_manifests()` lets `manifest.py`'s own
`read_manifest()` raise on a shape it cannot parse, rather than catching
and skipping. A dashboard that silently dropped one bad manifest from
the list would let an operator believe they were looking at the complete
run history when they were not — the same "a human must never believe
they're seeing the full picture when they're not" instinct behind
`suppress_rare_skipped_rules` being recorded rather than dropped
elsewhere in this codebase. `read_audit_entries()` returns an empty list
only for a genuinely absent file (a fresh deployment with zero runs so
far), never for a malformed one.

## Decision 6 — the access gate reads Streamlit's own resolved `server.address`, not a second custom setting

The first draft took a `bind_host` field on `DashboardSettings`,
resolved from its own `PRIVACY_ENGINE_DASHBOARD_BIND_HOST` env var,
independent of whatever `streamlit run --server.address` was actually
passed. Caught before shipping: those are two unrelated settings that
*look* connected. An operator could set the custom env var to
`"127.0.0.1"` (satisfying the gate) while the real server actually binds
to `0.0.0.0` via its own `--server.address` flag — exactly the
network-exposed-but-unguarded deployment §2.3 exists to prevent, reached
through a footgun the design itself introduced.

Fixed by deleting the second setting. `dashboard/app.py` reads
`st.get_option("server.address")` — Streamlit's own resolved value,
after its CLI flags and `config.toml` are already applied — so there is
one source of truth, not two that can silently drift.

Confirmed empirically (`python -c "import streamlit as st;
print(st.get_option('server.address'))"`): the default, with no
`--server.address` passed at all, is `None`. Tornado's own binding
behavior for an unset address is to listen on all interfaces — so `None`
is the network-exposed case, not a localhost default. `dashboard/auth.py`
treats `None` accordingly: only an *explicit* `"127.0.0.1"` / `"localhost"`
/ `"::1"` skips the auth requirement. An operator gets a token-free
dashboard only by deliberately passing `--server.address 127.0.0.1`;
leaving the flag off requires a token exactly like passing `0.0.0.0`
does. Binding to nothing explicit at all must never be the accidentally-
easy path, which an unset-defaults-to-localhost assumption would have
made it.

## Decision 7 — one shared token, not the API's two roles

`api/auth.py` splits RUNNER (trigger + basic status) from AUDITOR (status
+ risk/override detail) because triggering a run and reading its result
are different blast radii, and a leaked key for one must not grant the
other. The dashboard has no write capability at all — every viewer sees
the same read-only data — so there is no analogous split to make.
`PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN`, checked via
`hmac.compare_digest` against `?token=` in the URL (`CLAUDE.md` §10:
constant-time comparison for any token or key material), the same
`api/auth.py` precedent applied to a single-role surface.

## Decision 8 — the auth gate runs before any data is loaded, and both are verified together

`app.py`'s order: resolve settings → resolve the auth requirement → gate
on it (`st.stop()` on failure) → *then* call `list_manifests()`/
`read_audit_entries()`. Verified directly, not just visually: every
`AppTest`-based unauthorized-path test in
`tests/integration/test_dashboard_app.py` asserts `not at.dataframe` in
the same assertion as the "Unauthorized" message — proving no run data
reached the page, not just that an error string appeared somewhere
alongside data that rendered anyway.

## Consequences

- New runtime dependency: `streamlit` (`^1.62.0`), pulling in `pandas`
  (`>=1.4.0,<4`) as **streamlit's own** transitive dependency (confirmed
  via the wheel's `METADATA`: `Requires-Dist: pandas<4,>=1.4.0` — not
  optional in 1.62). `CLAUDE.md` §7's "pandas is not the target engine...
  do not add pandas as a runtime dependency" targets *this engine's* own
  dataframe choice — the same document already carves out exactly this
  shape of exception for PyArrow ("may remain an indirect or supporting
  dependency where the ecosystem requires it"). `dashboard/` code itself
  never imports pandas (or would trip
  `test_no_pandas_import_anywhere_under_src`, unchanged and still green);
  `test_no_pandas_runtime_dependency_in_pyproject` checks direct
  `pyproject.toml` dependencies only and also stays green — pandas
  reaches the lockfile solely through `streamlit`'s own `pyproject.toml`.
- `dashboard/` reaches 100% line/branch coverage (`app.py`, `auth.py`,
  `data.py`, `settings.py` all 100%) — verified separately from the
  six-package CI gate, the same precedent `jobs/`/`api/` already
  established (their own docstrings: "verified separately rather than
  silently expanding a command the plan states as fixed").
- Fifth architecture test (`test_dashboard_boundary.py`, 9 tests) — the
  suite is now 29 architecture tests across 5 files.
- Manual, real verification beyond the test suite: launched
  `streamlit run` against real manifests and a real audit log written by
  `manifest.py`/`observability/audit.py`'s own writers, confirmed in a
  live browser: (1) the run history table, composite-score-over-time
  chart, and audit log all render correctly against real data on
  `127.0.0.1`; (2) binding to `0.0.0.0` with no token configured refuses
  to start, printing the exact `ConfigurationError` message named above;
  (3) with a token configured, no `?token=` in the URL shows
  "Unauthorized" and renders no data; (4) a wrong token behaves
  identically; (5) the correct token in `?token=` unlocks the full page.
- `RunManifest`/`AuditEntry` are consumed exactly as `manifest.py`/
  `observability/audit.py` already define them — no new field was added
  to either for this phase; every number the dashboard shows already
  existed in a manifest or an audit entry before this package was
  written.

## Alternatives considered

- **Recomputing a fresher risk score in the dashboard** (e.g. re-running
  `validate/scorer.py` against a cached frame for a "what if" view).
  Rejected outright — this is precisely the "second place where privacy
  logic lives" §2.1 names, and the import-boundary architecture test
  makes it structurally impossible, not just discouraged.
- **Two roles mirroring the API's RUNNER/AUDITOR split.** Rejected — the
  dashboard has no write capability at all; a per-role split with
  nothing to differentiate is complexity with no boundary behind it
  (Decision 7).
- **A runtime import check instead of a text scan** (e.g. asserting
  `"privacy_engine.validate" not in sys.modules` after importing
  `dashboard.app`). Rejected per Decision 2 — only catches what a test
  actually exercises, not a dead but present import.
- **Defaulting `server.address` to `"127.0.0.1"` when `None`** (treating
  unset as safe). Rejected per Decision 6 — this is exactly the
  assumption that would make an unconfigured, accidentally
  network-exposed dashboard the easy, silent path.
