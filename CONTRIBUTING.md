# Contributing

Contributions are accepted under the Apache License 2.0 (see `LICENSE`).

## Setup and checks

```bash
poetry install
poetry run pytest -q
poetry run ruff check . && poetry run ruff format --check .
poetry run mypy --strict src/privacy_engine
```

Tests that need Vault or PostgreSQL are skipped unless the environment
variables named in each skip message are set.

## Rules that a change must keep

- **Never log, print or write a raw sensitive value**, including in exceptions
  and test failure output.
- **No real data.** Fixtures are synthetic and produced by committed generator
  code with a fixed seed. No data files, extracts or screenshots from real systems.
- **No hard-coded secrets.** A missing key fails at startup.
- **Fail closed.** Unknown classification means suppress; an inconclusive check
  means block.
- **Pseudonymisation is not anonymisation.** Do not word code or docs as if it were.
- **Domain knowledge lives in `domains/`**, never in the engine.
- **Deterministic output.** No clock reads or unseeded randomness in transforms
  or validators.
- Tests land with the code. Non-obvious decisions get an ADR in `docs/adr/`.

## About references in comments and docs

Some comments and ADRs cite `CLAUDE.md`, `PHASE_*_PLAN.md`, `PHASE_BRIEFS.md`
or readiness assessments. These were internal planning documents and are not
part of this repository. The rules above and the ADRs are the public record.
