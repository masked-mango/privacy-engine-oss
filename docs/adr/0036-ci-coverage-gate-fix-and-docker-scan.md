# 0036 — CI: fix the stale coverage gate, add the Docker build/verify/scan job

## Status: both jobs' commands verified locally; neither job verified on real GitHub Actions

Every command in the `lint-typecheck-test` job was run **verbatim,
locally** — not merely written and assumed correct. The `docker` job's
own commands (`docker build --target runtime`, `./scripts/
verify_docker_image.sh`) were unverifiable when this ADR was first
written (no `docker` binary in that environment) and have since been run
verbatim, locally, against a real Docker engine (Rancher Desktop) —
including finding and fixing a real bug the first real run surfaced
(`docs/adr/0035` §0) and adding a check the script itself was missing
(the shipped `CMD` starting and serving `/health`/`/ready`, not just
building). What remains unverified for both jobs is execution on real
GitHub Actions infrastructure itself: no `gh` CLI and no push credentials
exist in this environment, so `.github/workflows/ci.yml` has never
actually run on GitHub's runners. `CLAUDE.md` §14's verified/not-verified
discipline applies per-claim: "every command runs correctly" is now
verified; "this workflow executes correctly on GitHub Actions" is not.

## Context

`PHASE_6_PLAN.md` §5 asks CI to add, to the existing lint → format →
typecheck → test → gitleaks pipeline: "container build, image
vulnerability scan (trivy or grype), and the coverage gate extended to
`vault/` and `observability/`." §6.1 states the coverage command
explicitly and requires it to be identical in the local gate and in CI,
"so the gate and CI cannot drift."

## Decision 1 — the coverage command was genuinely stale; fixed to match §6.1 exactly

The pre-existing `.github/workflows/ci.yml` ran:

```
--cov=src/privacy_engine/classify --cov=src/privacy_engine/transforms \
--cov=src/privacy_engine/policy --cov=src/privacy_engine/validate --cov-fail-under=90
```

— missing `vault/` and `observability/`, exactly the gap §1.1 identified
and Step 0 already fixed in the *local* gate this session. This ADR
brings CI's own copy in line: the six-package command, verbatim, run and
confirmed locally before being placed in the workflow file (95.10%
measured, 902 tests passed with the current suite, 90% threshold met).
`jobs/` and `api/` — both added to this codebase after `PHASE_6_PLAN.md`
§6.1 named its six packages — are deliberately **not** folded into this
locked command. Both have their own test suites measured separately at
98%+ (`docs/adr/0033`, `docs/adr/0034`); expanding the stated command
would itself violate §6.1's "the same command goes into CI... so the gate
and CI cannot drift" instruction, applied here to mean *this specific
command stays exactly what the plan states*, not that coverage
requirements can never grow elsewhere.

## Decision 2 — the redundant double test run was collapsed, not preserved

The pre-existing workflow ran `poetry run pytest` (plain) and then
`poetry run pytest --cov=...` (coverage-scoped) as two separate lines —
running the entire suite twice. `pyproject.toml`'s
`[tool.pytest.ini_options]` sets `testpaths = ["tests"]` unconditionally;
`--cov` restricts which *source* is measured, not which *tests* run, so
the coverage-scoped invocation already executes every test the plain one
did. The plain run added zero signal for double the CI time. Collapsed to
one step; verified locally that the single coverage-scoped command
reports the full `902 passed` (or `920` with real Vault configured), not
a reduced set.

## Decision 3 — Python pinned to 3.12.7 in CI, matching the Docker base image and local dev

The prior workflow pinned `"3.11"`. `pyproject.toml` allows `>=3.11,<3.15`,
but `docs/adr/0035`'s Dockerfile pins `python:3.12.7-slim`, and this
session's local dev environment is also 3.12.7. Testing against a
different minor version than what ships (in the container) and what
authored the code (locally) weakens exactly the byte-identity /
determinism claims `CLAUDE.md` §4 and §11 care most about. Aligning all
three to 3.12.7 is a deliberate choice, not an oversight — a broader
version-compatibility matrix was considered and rejected as scope the
plan never asked for (`CLAUDE.md`'s working-method rules: don't add
abstractions or scope beyond the task).

## Decision 4 — a second job, `docker`, gated behind the first passing

`lint-typecheck-test` runs first; `docker` declares `needs:
lint-typecheck-test`, so a push that fails linting or tests never spends
CI minutes on a container build. The `docker` job: builds `runtime`
tagged `privacy-engine:ci-runtime` (the one stable tag the trivy step
needs — `scripts/verify_docker_image.sh`'s own internal builds use
dynamically-generated tags, so this one explicit build step is not
redundant with the script, only the previously-considered explicit
`verify` build was, and that duplicate step was removed), then runs
`scripts/verify_docker_image.sh` (docs/adr/0035's four proof points),
then scans `ci-runtime` with `aquasecurity/trivy-action`, failing on
`CRITICAL,HIGH` severity with `ignore-unfixed: true` (a CVE with no
available fix would only ever be resolved by a base-image bump the team
controls on its own schedule, not by failing every CI run on the same
un-actionable finding indefinitely).

**Unverified**: the `aquasecurity/trivy-action@0.28.0` version pin, and
whether that action's exact input shape (`image-ref`, `severity`,
`exit-code`, `ignore-unfixed`) matches what ships today — this session
has no network access to GitHub's Marketplace or Actions' own version
history to confirm. Whoever first runs this workflow for real should
confirm the action version resolves and its inputs are still current
before trusting a green `docker` job.

## Consequences

- CI's coverage gate and the local Step-0-style gate this session already
  ran are now textually identical, closing the exact drift §6.1 warns
  against.
- A red `docker` job now blocks nothing merge-critical by itself unless
  the team wires branch protection to require it — this ADR does not
  configure branch protection (a repository setting, not a workflow
  file), and that is a separate, human decision outside this commit's
  scope.
- The `docker` job's real first run is the actual verification for both
  this ADR and `docs/adr/0035` — until then, "the CI pipeline builds and
  scans the image" is a description, not a demonstration, per
  `PHASE_6_PLAN.md`'s own acceptance wording.

## Alternatives considered

- **grype instead of trivy.** Either satisfies §5's "trivy or grype"
  wording; trivy was chosen for its more widely-adopted GitHub Action and
  this project having no prior preference recorded either way.
- **Running the coverage gate against `jobs/`/`api/` too, in CI only
  (leaving the plan's six-package command as the "local" gate and a wider
  one in CI).** Rejected — two different gate definitions in two places is
  the exact drift §6.1 exists to prevent; if `jobs/`/`api/` coverage ever
  needs to be a hard CI gate rather than a separately-measured number,
  that is a deliberate, plan-level decision to make explicitly, not a
  silent CI-only expansion.
- **Failing the `docker` job on any trivy finding, `ignore-unfixed`
  disabled.** Rejected — would make CI red on a CVE the team has no
  action to take on today, training reviewers to ignore a red build
  rather than investigate one, the opposite of the signal a security gate
  should send.
