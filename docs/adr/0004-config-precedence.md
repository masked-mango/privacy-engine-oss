# 0004 — Explicit configuration precedence, not pydantic-settings' automatic env absorption

## Context

`config/settings.py`'s `Settings` model needs a documented precedence chain:
field defaults, an optional `--config` YAML file, `PRIVACY_ENGINE_*`
environment variables, and explicit CLI flags, in that order (CLI wins).

The first draft assumed `pydantic-settings`' `BaseSettings` would absorb this
transparently: load YAML file values, then construct `Settings(**yaml_dict)`,
and let `BaseSettings`' built-in environment-variable handling fill in the
rest. This is unsafe: `pydantic-settings` ranks *explicit constructor
kwargs* above environment variables. Passing YAML values as
`Settings(**yaml_dict)` makes them explicit kwargs, which would silently
outrank a `PRIVACY_ENGINE_*` environment variable set for the same key —
inverting the documented `file < env` order without any visible error.

## Decision

- `Settings` (`config/settings.py`) is a plain `pydantic.BaseModel`, not
  `pydantic-settings.BaseSettings`. It has no automatic environment-variable
  behavior of its own.
- `config/loader.py::resolve_settings()` is the single, explicit,
  independently-testable function that implements the precedence chain: it
  reads the optional YAML file, reads only the `PRIVACY_ENGINE_*` environment
  variables that are actually set (not the class defaults — see
  `_env_only_values()`), merges `{**file_values, **env_values,
  **cli_overrides}` in that order, and constructs `Settings(**merged)` once.
  Any validation failure is caught and re-raised as a `ConfigurationError`
  naming the offending key.
- `cli.py` only forwards CLI overrides for options the user actually typed
  (`typer` options default to `None`, and `None` values are excluded from
  `cli_overrides`) — a `typer`-filled-in default must never be mistaken for
  an explicit user override, or it would incorrectly outrank the env/file
  layers.
- `Settings` construction is never called directly anywhere else in the
  codebase; `resolve_settings()` is the only call site, so there is exactly
  one place precedence can be implemented incorrectly, and it is
  unit-tested directly (`tests/unit/test_config.py::
  test_precedence_default_below_file_below_env_below_cli`).

## Alternatives considered

- **`pydantic-settings.BaseSettings` with YAML absorbed via constructor
  kwargs** (the original draft): rejected for the reason above — it inverts
  the documented precedence silently, which is a worse failure mode than an
  explicit, visible bug, because it would only surface when a file and an
  env var disagreed for the same key in production.
- **A YAML `SettingsSource` plugged into `pydantic-settings`' documented
  multi-source mechanism**: considered, but the specific ordering guarantees
  of chaining custom sources were not something this review verified against
  the installed `pydantic-settings` version, and CLAUDE.md's engineering
  practice (§13) favors not trusting unverified library behavior for a
  security-relevant precedence chain. An explicit ~20-line function that is
  directly unit-tested was judged safer than an unverified library feature.

## Consequences

- Precedence is a plain, readable dict-merge, not implicit library behavior
  — anyone reading `resolve_settings()` sees the entire precedence chain in
  one place.
- Adding a new `Settings` field automatically participates in the
  environment layer (`_env_only_values()` iterates `Settings.model_fields`),
  but does *not* automatically participate unless a corresponding
  `PRIVACY_ENGINE_<FIELD>` naming convention is followed — this is a
  deliberate, simple, single naming rule rather than configurable per-field
  env var names.
