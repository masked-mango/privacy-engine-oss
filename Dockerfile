# syntax=docker/dockerfile:1
#
# Multi-stage build -- PHASE_6_PLAN.md section 5 / step 6, docs/adr/0035.
#
#   builder  -- resolves and installs every dependency, including the
#               spaCy model pyproject.toml pins by release URL (CLAUDE.md
#               section 1.4/section 7). A model/benchmark mismatch fails
#               closed at container STARTUP (Phase 4's min_redaction_recall
#               check), never silently mid-build.
#   runtime  -- the shippable image. Lean: no compiler, no Poetry, no
#               tests/, non-root, no secret ever baked in as an ENV or
#               COPY -- every secret (HMAC keys, API keys, Vault token)
#               is read from the environment at container start,
#               unchanged from how the CLI has always resolved them.
#   verify   -- FROM runtime, adds pytest + tests/ -- used ONLY by CI's
#               image-verification step (section 6.3) and never pushed to
#               a registry. Verifies the ACTUAL runtime image, not a
#               derived "test flavour" of it: `docker build --target
#               verify` extends the exact layers that ship.
#
# NOT VERIFIED BY BUILDING/RUNNING -- Docker is unavailable in the
# environment this file was authored in (no docker/podman/nerdctl
# binary). Every claim below follows the plan's spec and this project's
# existing conventions (poetry.lock, pyproject.toml's pinned model URL,
# domains/ layout) but has not been built or run. See docs/adr/0035 for
# what CI (step 7) or a human with Docker must still confirm.

FROM python:3.12.7-slim AS builder

ENV POETRY_VERSION=2.4.1 \
    POETRY_HOME=/opt/poetry \
    POETRY_VIRTUALENVS_IN_PROJECT=true \
    POETRY_NO_INTERACTION=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends build-essential curl \
    && rm -rf /var/lib/apt/lists/*

RUN curl -sSL https://install.python-poetry.org | python3 - --version ${POETRY_VERSION}
ENV PATH="${POETRY_HOME}/bin:${PATH}"

WORKDIR /app
# Deliberately /app, matching the runtime stage's own WORKDIR exactly --
# not /build. Poetry venv console-scripts (pip, uvicorn, every entry
# point) get an ABSOLUTE shebang baked in at install time
# (`#!/app/.venv/bin/python`), pointing at wherever the venv was created.
# `COPY --from=builder` moves the .venv FILES to the runtime stage but
# does not rewrite those baked-in shebang strings -- so if this stage's
# venv were created at a different path (the original /build), every
# console-script would carry a shebang pointing at a path that does not
# exist in the runtime image. Confirmed the hard way: this Dockerfile
# originally used WORKDIR /build here, built successfully with no error,
# and the resulting image's own CMD failed at `docker run` with `exec
# /app/.venv/bin/uvicorn: no such file or directory` -- a real, run-time-
# only failure a build-time check cannot catch. Matching the two WORKDIRs
# is the fix: the venv is created at the exact path it will be copied to,
# so every shebang is already correct and nothing needs rewriting.

# --no-root, deliberately: this stage installs DEPENDENCIES only, never
# the project's own package. Whether `poetry install` (without --no-root)
# installs the root package as a real wheel or as an editable reference
# back to /app/src is a Poetry-version/config detail this Dockerfile does
# not want to depend on -- the runtime stage puts src/ on PYTHONPATH
# directly instead (see below), unambiguous regardless of Poetry's
# root-package install behaviour.
COPY pyproject.toml poetry.lock ./
RUN poetry install --only main --no-root
# The running service never installs packages, and pip carries its own old
# copy of setuptools that the image scan reports. Leave it out of the venv.
RUN /app/.venv/bin/python -m pip uninstall --yes pip


FROM python:3.12.7-slim AS runtime

LABEL org.opencontainers.image.title="privacy-engine" \
      org.opencontainers.image.description="Domain-agnostic privacy engine" \
      privacy_engine.spacy_model="en_core_web_sm-3.8.0"
# The LABEL above is section 6.3's "model version present" static
# assertion -- pyproject.toml's own pinned release URL is the single
# source of truth this label restates for `docker inspect`, never the
# other way around; if the pin changes, this line changes in the same
# commit (mirrors CLAUDE.md section 8's "parallel lists drift" instinct
# applied to a Dockerfile label instead of a Python list).

# Applies Debian's own security patches to whatever the base image tag
# already has installed, before anything else -- the base image tag is
# pinned for build reproducibility (CLAUDE.md section 4), but a pinned
# tag accumulates OS-level CVEs as Debian issues patches for packages
# already baked into `python:3.12.7-slim` (openssl, perl-base, etc.).
# A Trivy scan found 41 fixable Debian-layer HIGH/CRITICAL CVEs on this
# image before this line existed. `apt-get upgrade`
# does not touch the pinned base image tag itself or add new packages -- it only patches the packages that tag already ships, which is exactly
# what a CVE-clean image needs and does not conflict with reproducibility
# (the golden byte-identity test proves this doesn't change the engine's
# own output).
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

RUN groupadd --system privacy && useradd --system --gid privacy --home-dir /app --no-create-home privacy

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONPATH="/app/src" \
    PYTHONUNBUFFERED=1

COPY src/ ./src/
# Only the three domain packs meant to run without further
# configuration -- domains/tokenisation_demo (Phase 5's golden
# reversible_encrypt pack) is deliberately excluded: baking it in would
# make GET /ready silently require a reachable Vault for every
# deployment of this image, including a first `docker run` with no
# Vault configured at all. An operator who wants tokenisation_demo (or
# their own proprietary pack) mounts a volume over /app/domains and sets
# PRIVACY_ENGINE_API_DOMAINS_ROOT -- domains_root has always been
# configuration, never a build-time constant (CLAUDE.md section 2).
COPY domains/_base ./domains/_base
COPY domains/insurance ./domains/insurance
COPY domains/hr ./domains/hr
COPY domains/healthcare ./domains/healthcare
# The one committed release artifact Phase 4's min_redaction_recall
# startup check consults by its CWD-relative default path
# (config/settings.py, api/settings.py) -- not the rest of tests/.
COPY tests/fixtures/redaction_benchmarks.json ./tests/fixtures/redaction_benchmarks.json

# Default job-store and audit-log locations -- an operator overriding
# PRIVACY_ENGINE_API_JOBS_ROOT / PRIVACY_ENGINE_API_AUDIT_LOG_PATH to a
# mounted volume gets persistence across container replacement; left at
# these defaults, job state and the audit trail are only as durable as
# the container's own writable layer (stated in the runbook, step 8 --
# the same "state the in-flight-run behaviour explicitly" discipline
# docs/adr/0033 already applies to a process restart, extended here to a
# container replacement).
RUN mkdir -p /app/jobs /app/audit && chown -R privacy:privacy /app

# No secret is ever set here. PRIVACY_ENGINE_HMAC_KEY__<PACK>,
# PRIVACY_ENGINE_API_KEY__RUNNER, PRIVACY_ENGINE_API_KEY__AUDITOR, and
# (only if a mounted pack uses reversible_encrypt)
# PRIVACY_ENGINE_VAULT_ADDR / PRIVACY_ENGINE_VAULT_TOKEN /
# PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__<PACK> are supplied by the
# deployment platform's own secret mechanism at `docker run`/orchestrator
# time -- never baked into an image layer (CLAUDE.md section 1 rule 3;
# section 10: "no secret ever reaches a log, a manifest, an error
# message, or a test fixture" extended here to "or an image layer").

USER privacy

EXPOSE 8000

CMD ["uvicorn", "privacy_engine.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]


FROM runtime AS verify
# CI-only (step 7) -- never pushed to a registry. Extends the exact
# runtime layers above rather than a separately-built "test image", so
# passing this stage's checks is evidence about the image that actually
# ships, not a derived one that merely resembles it.
USER root
# pip was removed from the runtime venv; restore it for this test-only stage.
RUN /app/.venv/bin/python -m ensurepip \
    && /app/.venv/bin/python -m pip install --no-cache-dir pytest pytest-cov hypothesis
COPY tests/ ./tests/
USER privacy
