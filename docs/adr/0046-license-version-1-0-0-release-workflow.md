# 0046 — Proprietary LICENSE, version 1.0.0, and a GHCR release workflow

> **License decision superseded by ADR 0047** (Apache-2.0). The version and
> release-workflow decisions below still stand.

## Context

`AWS_MARKETPLACE_READINESS.md` §3.3 named three commercial/legal gaps together:
no `LICENSE` file, no `license` field in `pyproject.toml`, and a `version = "0.1.0"`
that "reads as prerelease against the 'no beta products' rule." Marketplace also
requires a listed image to actually be published somewhere pullable — this repo had
no release pipeline that produces one at all, only `ci.yml`'s docker job, which
builds and verifies on every push but never publishes.

## Decision 1 — a proprietary "all rights reserved" LICENSE, not an open-source one

This is a commercial product, not an open-source project — an OSI license (MIT,
Apache-2.0, etc.) would grant redistribution and modification rights this product's
whole business model depends on withholding. The `LICENSE` file states: no
redistribution, no reverse engineering, no derivative works, usage governed by a
separate Order/Subscription (the AWS Marketplace listing itself is such an Order).
It explicitly carves out the third-party open-source components already bundled
(Polars, Presidio, spaCy, Pydantic, FastAPI, and their transitive trees) — those stay
governed by their own licenses; this license restricts the privacy-engine code, not
what those components' own licenses already grant.

**Stated in the file itself, not left implicit:** this is a starting template, not a
substitute for legal review before an actual listing or customer contract. The same
"I am not a lawyer, get an opinion" discipline `AWS_MARKETPLACE_READINESS.md` §2.1
already applied to the Vault/BUSL question applies here — a license text is exactly
the kind of artifact where "looks reasonable" and "is enforceable in your
jurisdiction, for your entity" are different bars, and only one of them is checkable
by running a test suite.

`pyproject.toml` gains `license = "Proprietary"` — a plain string, not an SPDX
identifier (there is no SPDX code for "all rights reserved commercial," by design;
SPDX's list is open-source licenses).

## Decision 2 — version 1.0.0, not an incremental 0.x bump

Marketplace explicitly disallows beta/prerelease listings, and semantic versioning
reads any `0.x` as exactly that — "not yet API-stable, expect breaking changes."
`PIPELINE_VERSION` in `manifest.py` (currently `"5"`) is a **separate, unrelated**
version — the manifest schema's own compatibility marker, bumped on breaking output
shape changes across phases. This ADR does not touch it, and the two must never be
conflated: `pyproject.toml`'s version answers "is this package release-quality,"
`PIPELINE_VERSION` answers "what shape is this manifest." Bumping one has no bearing
on the other.

## Decision 3 — a separate, self-contained `release.yml`, not a reference to `ci.yml`'s already-passed docker job

A git tag can point at any commit — not necessarily the one whose own `ci.yml` run is
the most recent, or even one that ran CI at all (a tag pushed against an older
commit, for instance). Trusting "CI already passed for this commit" would mean
publishing an image whose build/verify/scan result might be stale or might never have
run. `release.yml` re-runs the identical build → `verify_docker_image.sh` → trivy
scan sequence `ci.yml`'s `docker` job already runs — genuine duplication, accepted
deliberately, because the alternative (trusting a separate workflow's historical
result) is the weaker guarantee for a step whose failure mode is "a vulnerable or
broken image gets published under a version tag."

**A new check neither workflow had before:** the release workflow confirms the git
tag matches `pyproject.toml`'s own declared version before building anything,
failing loudly on a mismatch. This is the same "parallel lists drift" instinct
(`CLAUDE.md` §8) applied to a release tag instead of a hand-maintained list — a
`v1.0.0` tag published against a `pyproject.toml` still reading `1.0.1-dev` (or vice
versa) is exactly the kind of small inconsistency that becomes confusing evidence
during an incident, and it is cheap to catch before any image is built.

## Decision 4 — single-architecture (`linux/amd64`), multi-arch deliberately deferred

GitHub's `ubuntu-latest` runners build `linux/amd64` natively via plain `docker
build`; `ci.yml`'s existing docker job already verifies exactly that architecture. A
genuine multi-arch release (needed for the ECS/Fargate artifacts' own default of
`ARM64`/Graviton, `docs/adr/0045`) requires `buildx` and registry-level manifest
lists — a different build path than the one this repo's verification has ever
exercised. Building that now, unverified, would ship an unverified arm64 image next
to a verified amd64 one under the same tag — worse than shipping one clearly-labelled
architecture and stating the gap. `release.yml`'s own header comment states this
explicitly as a known follow-up, not a silent limitation.

## Consequences

- New `LICENSE` file at the repo root.
- `pyproject.toml`: `version = "1.0.0"`, new `license = "Proprietary"` field.
  `poetry check` and `poetry check --lock` both confirmed clean (only the
  pre-existing, unrelated `[tool.poetry]`-vs-`[project]` deprecation warnings this
  file already had before this change).
- New `.github/workflows/release.yml`, triggered on `v*` tags, gated on
  `contents: read` + `packages: write` permissions for `GITHUB_TOKEN` (no additional
  secret needed for GHCR).
- **Verified:** the tag/version-matching shell logic, tested directly against the
  real `pyproject.toml` for both the matching and mismatching cases; the GHCR
  lowercasing logic, tested against this repo's own real (mixed-case) name.
- **A verification gap found the hard way, corrected here.** `aquasecurity/
  trivy-action@v0.28.0`'s own tag resolved fine via GitHub's API — but the first
  real CI run still failed: `v0.28.0` is a *composite* action whose own `action.yaml`
  pins a second, nested action (`aquasecurity/setup-trivy@v0.2.1`) that had since been
  deleted upstream. Checking that a pinned action's own tag exists is not the same as
  checking that everything *it* pins still exists — a real, one-level-deeper failure
  mode this ADR's original verification pass did not check for. Fixed by bumping to
  `aquasecurity/trivy-action@v0.36.0` (both `ci.yml` and `release.yml`), whose own
  `action.yaml` pins its `setup-trivy` dependency by commit SHA rather than a tag —
  confirmed via GitHub's API that both the `v0.36.0` tag and the SHA it pins
  internally still resolve, and confirmed the four action inputs this project
  actually uses (`image-ref`, `severity`, `exit-code`, `ignore-unfixed`) are
  unchanged between `v0.28.0` and `v0.36.0`. **Not verified:** an actual tag push and
  publish to GHCR — no push credentials exist in this environment (unchanged from
  `docs/adr/0036`'s own standing gap). The first real tag push is the remaining
  confirmation, and per the lesson above, the correct next check if *that* run fails
  is one level deeper again, not just the top-level action reference.

## Alternatives considered

- **An OSI open-source license.** Rejected per Decision 1 — grants rights (
  redistribution, modification, competing use) this product's commercial model
  depends on withholding.
- **Referencing `ci.yml`'s docker job's result instead of re-running it.** Rejected
  per Decision 3 — a tag is not guaranteed to point at a commit whose CI run is
  current or exists at all; re-running is the stronger, self-contained guarantee.
- **Multi-arch release via buildx now.** Rejected per Decision 4 — an unverified
  build path publishing an unverified architecture is a worse outcome than a stated,
  scoped gap.
