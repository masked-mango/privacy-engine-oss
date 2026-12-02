# 0023 — Model pinning, determinism evidence, and `redact_free_text` as the second
row-wise transform exception

## Context

Phase 4 introduces the project's first dependency on a trained ML model
(`en_core_web_sm`, spaCy's small English NER pipeline, loaded via Presidio). Two
separate concerns follow directly from CLAUDE.md §4's determinism rule ("same input +
same key + same config + same reference date ⇒ byte-identical output") and §5's
row-wise-transform discipline ("pseudonymise... the only row-wise transform
permitted" — a sentence this ADR makes false and CLAUDE.md's own text was corrected
to match, in the same commit as this ADR):

1. A model is part of the pipeline's configuration surface the same way a policy or
   a taxonomy is. `spacy download` floats to whatever the latest release happens to
   be at install time — the opposite of pinned, reproducible dependencies §7's
   "pin everything, commit the lockfile" already requires for every other package.
2. Presidio's batch analysis (`BatchAnalyzerEngine`) genuinely needs a whole column's
   values at once — spaCy's `nlp.pipe()`-style batching happens inside it — which is
   architecturally the same shape as `pseudonymise`'s existing row-wise exception,
   not expression-native Polars work. Whether this is *actually* the second
   exception CLAUDE.md permits, or a design flaw to be re-architected away, needed
   settling with evidence, not assertion.

## Decision

### Model pinning

`en_core_web_sm` is a direct-URL Poetry dependency, not `spacy download`:

```toml
en-core-web-sm = {url = "https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl"}
```

This gives `poetry.lock` a real sha256 hash
(`1932429db727d4bff3deed6b34cfc05df17794f4a52eeb26cf8928f7c1a0fb85`) the same way
every other pinned dependency has one — `poetry install` fails loudly on a hash
mismatch, exactly like a tampered or drifted regular package would.

`transforms/redact.py` never constructs a bare `AnalyzerEngine()`. Discovered the
hard way during Step 2's exploration: doing so silently downloads Presidio's own
*default* model (`en_core_web_lg`, ~400MB) — a completely separate, unpinned model,
in addition to the deliberately pinned one, and a real violation of this project's
download-permission discipline (self-disclosed and corrected the same session it
happened). Every analyzer construction goes through `_build_analyzer()`, which
resolves the pinned model via an explicit `NlpEngineProvider` and verifies the loaded
model's actual reported version against `DEFAULT_MODEL_VERSION` before use
(`_load_nlp_engine`), raising `RedactionEngineError` — systemic, not a per-value
quarantine — on any mismatch. `importlib.util.find_spec()` checks the model package
is already installed *before* calling anything from spaCy or Presidio that could
attempt an install — `find_spec` only inspects already-installed packages, so it
cannot itself trigger a download, closing off spaCy's own failure mode where an
unrecognised model name falls through to `spacy.cli.download()` (which calls
`sys.exit()` on failure — not a catchable exception).

Model name, version, and the recognizer-set hash that determines matching behaviour
are recorded in the manifest (`RunManifest.redaction_benchmarks_consulted`, `docs/adr/
0024`) — "a different model is a different engine and its output is not comparable"
(PHASE_4_PLAN.md §3), so an auditor can tell which exact configuration produced a
given release without re-running anything.

### Determinism, asserted not assumed

spaCy inference should be deterministic for fixed weights (argmax over a fixed
network, no dropout at inference) — CLAUDE.md §4's own instruction is to assert this,
not assume it, since floating-point non-associativity under differing BLAS thread
counts is a real, plausible failure mode that would show up as a borderline entity
flipping between runs. `tests/unit/test_redact.py` asserts all three shapes this
could break in:

- Same column, twice in-process (`test_redaction_is_deterministic_within_a_process`).
- Same column, in a **fresh process**
  (`test_redaction_is_deterministic_across_a_fresh_process`) — catches anything that
  might depend on accumulated in-process state (e.g. Python's `@cache` on
  `_load_nlp_engine`) rather than genuinely the model + config.
- Two different `batch_size` values, same input
  (`test_redaction_is_deterministic_across_batch_sizes`) — batching must not be a
  hidden configuration input.

All three pass, real output. Determinism is not merely assumed for this model; it is
a green test suite.

### The second row-wise exception, with a real number

`RedactFreeTextTransform` uses `pl.Expr.map_batches()`, not `map_elements` —
batch-wise, not row-wise in the strict per-row sense, but still outside the pure
expression graph the same way `pseudonymise`'s `map_elements` is, for the same
underlying reason: Presidio's NER analysis and anonymisation have no Polars-native
equivalent to express as a lazy expression.

**Measured, not guessed, on the real golden `adjuster_notes` column (600 rows) at
`batch_size=32`:** ~930–1000 µs/document, so roughly 950–1000 seconds per million
rows — about 1000x `pseudonymise`'s ~3.4 µs/row (`docs/adr/0006`), which is the
expected shape of the comparison (NER model inference vs. a single HMAC computation),
stated plainly here rather than left to be discovered as a surprise in production.
Sweeping `batch_size` (8/32/64/128) on that same column showed diminishing returns
past 32 (~1192 µs/doc at the previous default of 8, ~923 µs/doc at 32, ~864 µs/doc at
128) — `DEFAULT_BATCH_SIZE` was moved from 8 to 32 as a direct consequence, still
overridable per pack via `config['batch_size']`.

**`CLAUDE.md` §5 is amended** (the same commit as this ADR) to read "two documented
exceptions... both measured, both ADR'd — never a third without the same evidence
bar," carrying this section's numbers rather than restating pseudonymise's alone.

## Alternatives considered

- **`spacy download` at install/CI time**: rejected outright — floats, no hash, the
  exact non-reproducibility §7 exists to prevent.
- **A bare `AnalyzerEngine()` relying on Presidio's own default resolution**:
  rejected after the `en_core_web_lg` incident — an unpinned, undeclared, much larger
  model silently entering the dependency surface is precisely the failure this ADR's
  pinning discipline exists to close off.
- **Re-architect `redact_free_text` to avoid row/batch-wise processing entirely**
  (e.g. pre-extract every document to a side table, process outside Polars, rejoin):
  rejected — adds real complexity and an extra join for no correctness benefit,
  `pl.Expr.map_batches()` already keeps the frame inside the lazy expression graph
  (never collected early just to redact one column), and the measured cost, while
  much higher than pseudonymise's, is an inherent property of running a neural NER
  model, not an artefact of how the batching is wired.
- **Treat the model as a startup-resolved implicit default with no explicit
  version-mismatch check**: rejected — a silently upgraded model (e.g. a future
  `pyproject.toml` bump to `en_core_web_sm` 3.9.0 without a corresponding benchmark
  re-sweep) would otherwise change redaction behaviour with no signal at all;
  `_load_nlp_engine`'s version check turns that into a loud `RedactionEngineError`
  instead.

## Consequences

- `transforms/redact.py`'s `DEFAULT_MODEL_NAME`/`DEFAULT_MODEL_VERSION` constants are
  the single source of truth for "which model" — `policy/validator.py`'s
  `min_redaction_recall` check and the sweep script both default to them, and a pack
  overriding `model_name`/`model_version` in its `redact_free_text` config is
  responsible for having a matching benchmark entry.
- A future spaCy/Presidio version bump requires, in order: updating the pinned
  wheel URL and hash, re-running `scripts/sweep_redaction_thresholds.py` against the
  new model, and only then updating `DEFAULT_MODEL_VERSION` — skipping the middle
  step means every pack routing to `redact_free_text` fails closed at startup with
  "no benchmark entry," which is the intended fail-closed behaviour, not a bug to
  route around.
- `CLAUDE.md` §5's row-wise-exception count is now a maintained invariant ("never a
  third without the same evidence bar") — a future third exception needs its own
  measured throughput number and its own ADR, not a quiet addition to the list.
