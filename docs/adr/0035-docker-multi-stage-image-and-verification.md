# 0035 — Docker: multi-stage image, non-root, and image verification

## Status: VERIFIED — built and run for real, against a real Docker engine

**Updated after this ADR's original "not verified" status turned out to
be hiding a real bug.** This ADR was first written in an environment with
no `docker`/`podman`/`nerdctl` binary available at all — every claim below
was design reasoning, not a run result. Once a real Docker engine (Rancher
Desktop) became available, `./scripts/verify_docker_image.sh` was run for
the first time, and **it found a genuine, build-succeeds-but-container-
cannot-start bug**, not a clean pass. See the new "§0 — What the first
real run found" below for the full account; the original §1 ("what a
Docker-capable run must still confirm") is retained below unmodified as
the historical record of what was, correctly, flagged as unconfirmed
before a real engine existed to confirm it.

**Now confirmed, for real:** `./scripts/verify_docker_image.sh` exits 0.
`builder`'s `poetry install --only main --no-root` succeeds without a
missing-compiler failure. `useradd`/`groupadd` behave as expected on
`python:3.12.7-slim`. The golden pipeline, run *inside* the built image
via the `verify` stage, passes byte-identically against the host-produced
golden artefacts (12/12 tests). Beyond the script's own checks: the
runtime image's actual `CMD` was run directly (`docker run`, no override)
with the same env vars the README's Docker section documents, and
`GET /health` returned `{"status":"ok"}` (200), `GET /ready` returned
`{"status":"ready","reasons":[]}` (200, all three baked-in domain packs
resolving cleanly), and `GET /metrics` served real Prometheus exposition
— the actual deployed behaviour, not a proxy for it.

## Context

`PHASE_6_PLAN.md` §5 asks for: "multi-stage, non-root, no secrets in the
image, spaCy model baked at build from the pinned URL... the model
version so the Phase 4 benchmark lookup resolves inside the container
exactly as it does locally." §6.3 defines "image verification" concretely:
run the golden pipeline *inside* the built image, byte-compare against
the host-produced golden artefact — proving four things at once (behaviour
unchanged across the packaging boundary, the baked model matches the
benchmark file, domain packs/identifiers/recognizers resolve inside the
image, and non-root actually works for real filesystem paths). §6.2
already resolved Helm as out of scope for this phase.

## Decision 1 — three stages: `builder`, `runtime`, `verify`

`builder` resolves and installs dependencies (including the spaCy model
`pyproject.toml` pins by release URL — `poetry install` installs it
exactly as `poetry.lock` records, so a mismatch fails closed at container
*startup*, per Phase 4's `min_redaction_recall` check, never silently
mid-build). `runtime` is the shippable image: no compiler, no Poetry
itself, no `tests/`, non-root. `verify` is `FROM runtime`, adding `pytest`
and `tests/` — used only by CI (`docker build --target verify`), never
pushed to a registry.

**`verify` extends `runtime`'s own layers rather than being built as a
separate "test image."** This is deliberate: `docker build --target
verify` shares every layer up through `runtime`, so a passing `verify`
build is evidence about the exact image that ships, not about a
differently-configured lookalike that merely resembles it.

## Decision 2 — dependencies only in `builder`; `PYTHONPATH`, not a root-package install, resolves `import privacy_engine`

`builder` runs `poetry install --only main --no-root` — dependencies
only, never installing the project's own package. Reason stated in the
Dockerfile itself: whether plain `poetry install` (without `--no-root`)
installs the root package as a real wheel or as an editable reference
back to `/app/src` is a Poetry-version/config detail this build does
not want to depend on. Instead, `runtime` sets `PYTHONPATH=/app/src` and
copies `src/` there directly: unambiguous regardless of how Poetry's
root-package install behaves, and removes an entire build step compared
to installing-then-re-verifying the root package.

(`builder`'s `WORKDIR` is `/app` — the same path as `runtime`'s — for a
reason unrelated to this decision: see §0 below.)

**This substitutes a real risk (an untested assumption about Poetry
internals) for a smaller, explicitly-flagged one**: `PYTHONPATH`-based
resolution is a well-understood Python mechanism, not a Poetry
implementation detail — the trade favours predictability over elegance,
matching the plan's own preference for load-bearing correctness over a
"cleaner-looking" build that depends on unverified tool behaviour.

## Decision 3 — three domain packs baked in, `tokenisation_demo` deliberately excluded

`domains/insurance`, `domains/hr`, `domains/healthcare`, and `domains/_base`
are copied into the image; `domains/tokenisation_demo` (Phase 5's golden
`reversible_encrypt` pack, `docs/adr/0029`) is not. Baking it in would
make `GET /ready` require a reachable Vault for every deployment of this
image, including a first `docker run` with nothing else configured — a
surprising default for a demo/first-run experience. `domains_root` has
always been configuration (`CLAUDE.md` §2), never a build-time constant:
an operator who wants `tokenisation_demo`, or a proprietary pack, mounts
a volume over `/app/domains` and sets `PRIVACY_ENGINE_API_DOMAINS_ROOT` —
nothing about the image needs to change.

## Decision 4 — no secret is ever baked in; job/audit state defaults to the container's writable layer

No `ENV` or `COPY` in the Dockerfile sets `PRIVACY_ENGINE_HMAC_KEY__*`,
`PRIVACY_ENGINE_API_KEY__*`, or any Vault credential — every secret is
supplied by the deployment platform at `docker run`/orchestrator time,
unchanged from how the CLI has always resolved them (`CLAUDE.md` §1 rule
3). `scripts/verify_docker_image.sh`'s static-assertion pass checks this
mechanically: it runs the built image and confirms none of six known
secret env-var names resolve to a non-empty value inside a *fresh*
container (one that received no `-e` flags), which would only be possible
if a value had been baked into the image itself.

`/app/jobs` and `/app/audit` are created and pre-owned by the non-root
user as sensible defaults, but are only as durable as the container's own
writable layer unless an operator mounts a volume over them — stated here
and repeated in the step 8 runbook, the same "state the behaviour
explicitly rather than leaving an operator to discover it" instinct
`docs/adr/0033` already applies to a process restart, extended to a
container *replacement*.

## Decision 5 — `scripts/verify_docker_image.sh` performs §6.3's checks mechanically

Rather than a written checklist a human re-derives each release, one
script performs, in order: (1) build `runtime`; (2) assert non-root via
`id -u`; (3) assert the `privacy_engine.spacy_model` LABEL is present via
`docker inspect`; (4) assert none of the known secret env-var names
resolve inside a fresh container; (5) build `verify`; (6) run
`pytest tests/golden/test_golden_run.py tests/golden/test_golden_classification.py`
*inside* a container from the `verify` image. Step (6) alone proves all
four of §6.3's behavioural claims at once, for the reason stated in the
script's own header: the golden run exercises three domain packs (proving
pack/identifier/recognizer resolution inside the image), the HR pack
routes `notes` through `redact_free_text` (so the test can only pass if
the baked spaCy model satisfies Phase 4's `min_redaction_recall` startup
check against the baked `redaction_benchmarks.json`), the byte-comparison
against the *host-produced* committed golden artefacts is the direct
determinism-across-the-packaging-boundary proof, and the whole run
executes as the unprivileged `privacy` user against real filesystem
paths inside the container (`tmp_path`-backed pytest output) — not merely
`whoami`.

## Consequences

- `pyproject.toml`'s pinned spaCy model URL remains the single source of
  truth; the Dockerfile's `privacy_engine.spacy_model` LABEL restates it
  for `docker inspect` and must be updated in the same commit if the pin
  changes (the "parallel lists drift" instinct, `CLAUDE.md` §8, applied
  to a Dockerfile label instead of a Python list) — nothing enforces this
  mechanically yet; a future improvement could assert the label matches
  the wheel filename actually installed, inside `scripts/
  verify_docker_image.sh`'s own checks.
- `.dockerignore` excludes `docs/`, dev-only caches, and anything
  secret-shaped (`.env*`, `*.pem`, `*.key`) from the build context —
  keeps the context small and ensures no `COPY` instruction, accidental
  or not, can reach a local secret file that was never meant to leave a
  developer's machine.
- Helm remains out of scope, per §6.2's already-settled reading — nothing
  in this ADR revisits that.

## §0 — What the first real run found: a build that succeeds but a container that cannot start

The very first `docker build --target runtime .` in a real Docker
environment succeeded with no error. The very first `docker run` against
that image — no override, the shipped `CMD` — failed immediately:

```
exec /app/.venv/bin/uvicorn: no such file or directory
```

Not "missing file" (the file existed) — an `exec` failure, because the
script's own shebang line pointed at an interpreter path that does not
exist in the runtime image:

```
$ docker run --rm --entrypoint sh <image> -c 'head -1 /app/.venv/bin/uvicorn'
#!/build/.venv/bin/python
```

**Root cause:** `builder`'s original `WORKDIR` was `/build`, and
`POETRY_VIRTUALENVS_IN_PROJECT=true` creates the venv inside the current
`WORKDIR` — so every console-script entry point Poetry installed
(`uvicorn`, `pip`, `faker`, `fastapi`, every one of them) got an
*absolute* shebang baked in at install time: `#!/build/.venv/bin/python`.
`runtime`'s `COPY --from=builder /build/.venv /app/.venv` moves the venv's
**files** to a new path, but `COPY` does not rewrite the contents of those
files — the shebang strings, baked in by Poetry/pip at install time,
stayed pointed at `/build/.venv/bin/python`, a path that exists nowhere in
the `runtime` stage's filesystem (only `/app` exists there). Every
console-script in the copied venv was silently broken; only `python`
itself worked (a real binary/symlink, not a shebang-based wrapper script),
which is exactly why the plain `python -c '...'` smoke check would have
passed while the actual `CMD` failed.

**This is a real instance of a well-known Python packaging limitation**:
a virtualenv is not relocatable by naively copying its files to a
different path, because console-script wrappers embed the venv's
absolute path at creation time, not a relative one. `docker build`'s own
success/failure signal cannot catch this — every instruction completed
without error; the break only manifests at `docker run`, which is exactly
why `scripts/verify_docker_image.sh`'s design (actually running the image,
not just building it) mattered, and also exactly why running only the
`verify` stage's `pytest` (which imports the package via `PYTHONPATH`,
never invoking a console-script) would **not** have caught this — the
bug was specifically in the shipped `CMD`'s own invocation path, a
surface `pytest` inside the container never exercises.

**Fix:** change `builder`'s `WORKDIR` from `/build` to `/app` — the exact
same path `runtime` already uses — so the venv is created at the precise
absolute path it will later be copied to. No shebang needs rewriting,
because none is ever wrong: `/app/.venv/bin/python` exists in both
stages, by construction. `runtime`'s `COPY --from=builder /build/.venv
/app/.venv` became `COPY --from=builder /app/.venv /app/.venv`. Verified
after the fix: `docker run` with the shipped `CMD` and no override starts
uvicorn cleanly, and `GET /health`/`GET /ready`/`GET /metrics` all
respond correctly (see the Status section above).

**Why this survived unverified for as long as it did:** the Dockerfile
was authored and reviewed carefully, following the plan's spec exactly —
and the bug is invisible to that kind of review, because nothing about
`WORKDIR /build` looks wrong in isolation. It only becomes a bug in
combination with a *different* `WORKDIR` in a *different* stage, and the
combination only fails at `docker run`, never at `docker build`. This is
the concrete version of what this ADR's original "not verified" status
was hedging against in the abstract — and the hedge was correct to exist.

## §1 — What a Docker-capable run had to confirm (historical; now all confirmed, see §0 and the Status section)

Retained as the record of what was, correctly, flagged as unconfirmed
before a real Docker engine existed to check it:

1. ~~`./scripts/verify_docker_image.sh` exits 0 from the repo root.~~
   **Confirmed** — after the §0 fix, exits 0.
2. ~~In particular: the `builder` stage's `poetry install --only main
   --no-root` succeeds without needing a C compiler for any dependency
   (the `build-essential` package is included defensively; whether it is
   actually load-bearing for any dependency in this lockfile, or every
   wheel here is prebuilt for `linux/amd64`, is itself unconfirmed).~~
   **Confirmed**, on `linux/arm64` (Rancher Desktop's Lima VM on Apple
   Silicon) — `build-essential`'s load-bearing status for this specific
   lockfile on this specific architecture remains unmeasured (the build
   succeeds either way, so nothing forces the question), but the install
   itself completes cleanly.
3. ~~`useradd`/`groupadd` are present and behave as expected on
   `python:3.12.7-slim` (Debian bookworm-based...).~~ **Confirmed** —
   the runtime image's non-root user (`uid 999`) is created and owns
   `/app/jobs`/`/app/audit` correctly.
4. ~~The golden-file byte comparison inside the `verify` container
   actually passes...~~ **Confirmed** — 12/12 golden tests pass inside
   the container, byte-identical against the host-produced artefacts.

## Alternatives considered

- **A single-stage image.** Rejected — ships a C compiler, Poetry itself,
  and the full `pip`/`poetry` cache into production for no runtime
  benefit, and makes "no secrets, no dev tooling" harder to audit by
  inspection.
- **Baking all five domain packs (including `tokenisation_demo`) in.**
  Rejected per Decision 3 — would make `/ready` fail by default for any
  deployment without Vault configured, the wrong default for a
  first-run/demo experience.
- **A separately-built test image for verification**, rather than a
  `verify` stage extending `runtime`. Rejected — testing a lookalike
  image proves less than testing the actual layers that would be pushed;
  the marginal cost of one more `FROM runtime` stage is small.
