# 0027 — reversible_encrypt orchestrator integration: subject routing, the
third pure-Polars exception, rank, and manifest visibility

## Context

ADR 0025 locked the erasure mechanism (per-subject Vault transit keys,
crypto-shredding via `trim`) and the action name (`reversible_encrypt`). ADR
0026 locked the determinism contract and disclosed the equality-leak
trade-off. Neither ADR specified how `reversible_encrypt` actually reaches a
row in the orchestrator pipeline — that was deliberately left for this
implementation step, per `PHASE_5_PLAN.md` §4's roadmap ("vault/ package" →
"Erasure mechanism (the largest piece)" → "transforms/tokenize.py +
registrations").

Four decisions turned out to be genuinely open, not mechanical follow-through
from 0025/0026, and are recorded here together because they interlock: how a
row finds its subject's key, whether the transform can stay a pure Polars
expression, where `reversible_encrypt` sits in the rank table, and how its
higher-risk artefact becomes visible in the manifest.

## Decision 1 — subject routing: a declared field, captured before the loop

Per-subject keys require knowing, for every row, *which* subject that row
belongs to. Nothing in the schema before this phase named such a field —
`policy_number`, `record_id`, `employee_id` all exist as independently
classified columns, none marked as "the" subject identifier.

`Policy` gains `subject_id_field: str | None` (`policy/schema.py`), declared
against post-alias canonical names (the same convention `output_allowlist`
already uses). `policy/validator.py` adds
`_check_subject_id_field_required_for_reversible_encrypt`: required, at
startup, iff any ladder (rule or category_fallback, any level) resolves to
`reversible_encrypt` — reusing a new public `policy_uses_action()` helper
extracted from the same ladder-walk `_check_redaction_recall_benchmarked`
already needed for `redact_free_text`, so both "does this pack use action X"
questions share one implementation.

**The raw subject id must be captured before the per-classification loop
begins, not read from wherever `subject_id_field`'s own output column ends up
by the time a later field is processed.** `orchestrator.py` threads one
`pl.LazyFrame` through every classification's transform in sequence,
overwriting each column in place. If `subject_id_field` itself resolves to
some action (pseudonymise, generalise, or even `reversible_encrypt` on the
identifier itself — all legitimate), and that resolution happens to run
*before* a different `reversible_encrypt` column in loop order, every
row after that point would derive its Vault key from a value that no longer
matches the original — a silent, order-dependent bug. The fix: capture the
raw value into a hidden sidecar column immediately after `source.read()`
(`_SUBJECT_ID_RAW_COLUMN`, the same convention `transforms/_quarantine.py`'s
sidecar columns already use), before any transform in the loop runs. Every
`reversible_encrypt` invocation routes off this sidecar; it is stripped
before `collect()`'s output the same way quarantine sidecars are, and never
reaches a `Sink`.

A pack that declares `subject_id_field` but whose actual run data lacks that
column aborts immediately (`PolicyError`, at the point `fields` is known) —
there is no way to route any row without it, and failing here is far clearer
than the `ColumnNotFound` a bare `pl.col(...)` reference would raise deep
inside a later `collect()`.

## Decision 2 — the third pure-Polars exception

`CLAUDE.md` §5 caps documented exceptions to "transforms are pure Polars
expressions" at two (`pseudonymise`, `redact_free_text`) and requires
measured, ADR'd evidence before a third. `PHASE_5_PLAN.md` §5 anticipated
this exact collision ("network I/O in the data path... needs CLAUDE.md's
third amendment") but did not pre-authorise it — confirmed with the user
before writing any code (`CLAUDE.md` §0: "if a rule blocks you, stop and
ask").

`reversible_encrypt` cannot be pure-expression for a reason distinct from
both existing exceptions: like `redact_free_text` it is network-bound (no
Polars-native Vault client), but unlike `redact_free_text` — which batches
the *whole column* into one Presidio call — its batching key is *derived per
row*: each row's subject id selects a different Vault key, so a single
column-wide batch call is not even meaningful. The shape that resolves this
without forcing an eager `.collect()`: `pl.struct` combining the subject-id
sidecar and the target column, passed through `pl.Expr.map_batches`. The
callback receives the whole column as struct-typed rows, groups indices by
derived key internally, and issues one `encrypt_batch` call per *unique
subject*, not per row — reusing the exact mechanism (`map_batches`) `redact.py`
established, applied to a materially different batching shape.

**Measured**, against a real dev-mode Vault (not the fake — the evidence bar
`pseudonymise`/`redact_free_text` were held to):

```
rows=2000 unique_subjects=200 (10 rows/subject)
elapsed=1.409s   per_row=704.6us   per_subject_call=7.05ms
naive per-row baseline: elapsed=2.890s   per_row=1445.1us
subject-grouping speedup: 2.05x
```

The naive baseline calls `ensure_subject_key` (a full read-or-create round
trip) and `encrypt_batch` once per *row*; the real implementation calls both
once per *unique subject*. At a 10-rows-per-subject ratio the redundant
key-existence round trip, not the encrypt call itself, dominates the
difference — and this was measured over loopback to a local dev server, so a
real network hop to a production Vault would widen the gap further, not
narrow it. Batching by subject is not an optimisation left on the table; it
is the difference between one round trip and ten for a dataset where a
subject appears in several rows (multiple claims per policyholder, multiple
transactions per account holder), which is the common shape this mechanism
exists to serve.

`CLAUDE.md` §5 is amended in the same commit to state this as the third
exception, with the numbers above, following the exact citation format the
first two use.

## Decision 3 — rank: its own tier, not a shared one

`PHASE_5_PLAN.md` §4 deliberately deferred `_ACTION_RANK`'s re-spacing until
the mechanism was locked, warning that a reversible operation "does not
necessarily sort adjacently" with `pseudonymise`. Now that it is locked:
`reversible_encrypt` gets its own rank (20), between the irreversible
reductions (`pseudonymise`, the four `generalise_*` transforms,
`redact_free_text` — all re-spaced to 10) and cleartext `passthrough`
(re-spaced to 30). `suppress_column` stays 0.

Reasoning: every rank-10 action reduces precision — the reduction is the
protection, and it cannot be undone from the output alone. `reversible_encrypt`
does not reduce precision at all; the ciphertext carries the same entropy as
the plaintext and is fully recoverable given Vault access. Ranking it
alongside `pseudonymise` would misstate that a union-group tie between them
is a tie of *equivalent* protection, which it is not. Ranking it below
`passthrough` would be worse — an authenticated, audit-logged Vault operation
gates the ciphertext; cleartext has no such gate. Spacing at 0/10/20/30
(rather than renumbering 0/1/2/3/4) leaves room either side of every rank for
whatever Phase 6+ adds next, closing the exact concern `PHASE_5_PLAN.md` §4
raised about re-spacing being "a guess defended later."

## Decision 4 — quarantine-capability and manifest visibility

**Quarantine.** ADR 0025 provisionally excluded `reversible_encrypt` from
`_QUARANTINE_CAPABLE_ACTIONS` "until the fail-closed Vault-failure behaviour
is built and tested," reasoning that a quarantined *value* is the wrong
semantics for a Vault *outage*. Building the transform surfaced a needed
distinction that reasoning conflated: `_QUARANTINE_CAPABLE_ACTIONS`
membership only controls whether `orchestrator.py` tallies a
`__quarantine_reason__` sidecar for that action — it has no bearing on
whether a Vault connectivity failure is caught anywhere. `reversible_encrypt`
now IS quarantine-capable, but for exactly one, narrow, pre-network
condition: a missing or blank subject id for a given row. That is a
value-level, per-row data-quality signal (`CLAUDE.md` §1 rule 5's quarantine
side of the distinction) — `transforms/tokenize.py` detects it and excludes
the row from any Vault call entirely, before any network I/O is attempted, the
same way `redact_free_text` excludes null/empty text from analysis. A
genuine `VaultConnectionError` — key-not-found, auth failure, network
timeout — is never caught inside the transform; it propagates out of the
batch callback, out of `map_batches`, out of `collect()`, and aborts the
whole run with no data and no manifest, exactly as `PHASE_5_PLAN.md` §1.2
requires. The two failure classes are handled by entirely different code
paths (a pre-check that never touches Vault, versus an uncaught exception
that does); quarantine-capability for the former does not risk misrepresenting
the latter.

**Manifest.** `PHASE_5_PLAN.md` §4's "gate blind spot, third occurrence"
requires recording `reversible_tokens_released` plus a key identifier and
version, printed at every risk level, never scored — the same treatment
`direct_identifiers_released` (decision 14) and `free_text_columns_released`
(Phase 4 decision 4) already got, because every validation check in this
engine measures quasi-identifier linkage only, and a reversible token is a
categorically different risk (a path back to the original value) invisible
to that composite by construction.

Implemented as `reversible_tokens_released: list[str]` (column names,
sorted, mirroring the existing two lists exactly) and
`subject_key_naming_key_identifier: str | None` (the env var *name* from
`config/keys.py`'s `subject_key_naming_key_env_var()`, never the key value —
present iff the list is non-empty, enforced by a manifest validator mirroring
the existing free-text/benchmark pairing check). **Deliberately not a single
global "key version"** the way `key_identifier`/`key_version` record
`pseudonymise`'s one shared HMAC key: `reversible_encrypt`'s key material is
genuinely per-subject (crypto-shredding), so there is no one Vault key
version to name for a whole run — fabricating one would misrepresent the
mechanism the same way a false "anonymised" claim would. `PIPELINE_VERSION`
bumps to `"5"`.

A `DIRECT_IDENTIFIER` routed through `reversible_encrypt` is Vault
ciphertext, not cleartext, so `_ACTIONS_THAT_PROTECT_A_DIRECT_IDENTIFIER`
gains `reversible_encrypt` alongside `pseudonymise`/`suppress_column` —
excluding it from `direct_identifiers_released` (which means "released in
the clear," which ciphertext is not) while `reversible_tokens_released`
gives it its own, separate, undiminished visibility. Both lists together, not
either alone, describe the actual risk correctly.

## Consequences

- `orchestrator.py` gained its first direct `polars` import (`pl.col(...)`
  for the sidecar capture) — previously every column expression it touched
  came pre-built from a transform. This is a narrow, justified exception to
  that pattern, not a general loosening: the orchestrator still never
  branches on an action name, and every other frame operation it performs
  (`.collect()`, `.drop()`, `.lazy()`) was already direct Polars usage
  without an explicit `pl` import, because those are method calls on
  objects transforms handed back, not new expression construction.
- Every fake/real behavioural gap the build surfaced along the way is fixed
  in `vault/fake.py` itself, not papered over in the transform or the
  orchestrator: `create_convergent_key` on an existing name is now a real
  no-op (verified against real Vault — re-issuing create does not reset
  `latest_version`), matching what `ensure_subject_key`
  (`vault/erasure.py`) depends on being safe to call before every batch.
- `erase_subject` (`vault/erasure.py`) rotates *twice* beyond the last used
  version, not once — the first draft rotated once and set both floors to
  the same value, which `update_key_config`'s own "min_encryption_version
  must exceed min_decryption_version" rule (verified against real Vault)
  rejects. Two rotations give two fresh, never-used versions: one for each
  floor, both above every version that ever held real data.
- Deferred, not decided here: detokenisation and its audit log (§1.3 —
  "audit before capability," ships before any decrypt path does), the key
  rotation procedure and its test, and a golden tokenisation domain-pack
  fixture. `PHASE_5_PLAN.md` §4's roadmap places all three after this step.

## Alternatives considered

- **Reading `subject_id_field`'s value from wherever the loop leaves that
  column, instead of a captured sidecar.** Rejected: order-dependent and
  silently wrong the moment `subject_id_field` itself resolves to any
  non-identity action before a `reversible_encrypt` column is processed —
  found during design, not by a failing test, which is exactly the kind of
  bug this session's "verify before trusting" discipline exists to catch
  before it ships.
- **Ranking `reversible_encrypt` at the same tier as `pseudonymise`.**
  Rejected per Decision 3 — conflates "precision-reducing and irreversible"
  with "access-controlled and reversible," two different protection
  properties a union-group tie-break must not treat as equal.
- **A single manifest-level Vault key version field, mirroring
  `key_identifier`/`key_version`.** Rejected per Decision 4 — there is no
  single version under crypto-shredding, and inventing one to fit the
  existing shape would be exactly the kind of overclaim
  `test_claim_vocabulary.py` and `CLAUDE.md` §1 rule 4 exist to prevent.
