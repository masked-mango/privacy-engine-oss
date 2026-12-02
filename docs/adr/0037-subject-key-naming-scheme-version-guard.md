# 0037 — Subject-key naming scheme version guard (rollback safety)

## Context

`PHASE_6_PLAN.md` §5's rollback section describes a required guarantee:

> A prior image whose subject-key naming or derivation differs will
> resolve the *same subject* to a *different key name*, then happily
> create it. The result is a second live key for that subject, the
> original orphaned, and an erasure that destroys the wrong one while
> reporting success... So the rollback procedure states a supported-
> version floor for the key-state schema, and the engine **refuses to
> start against key state it does not understand** rather than
> proceeding.

While writing the step 8 runbook, this session found that **no such
mechanism existed**. `vault/subject_keys.py`'s `derive_subject_key_name`
bakes its naming rule (a prefix, a truncated HMAC-SHA256 digest length,
and a canonicalisation rule) directly into code with no version marker
anywhere, and nothing at startup checks it. The failure mode the plan
describes was real and unmitigated: any future change to that function
would silently and successfully create duplicate, orphaned keys for
every subject already in Vault, with no error at any point — the failure
looks exactly like ordinary successful operation. Rather than write a
runbook procedure describing protection that did not exist, this session
built the mechanism first.

## Decision 1 — an exact-match version declaration, not a floor

`SUBJECT_KEY_NAMING_SCHEME_VERSION = 1` (`vault/subject_keys.py`) is
bumped whenever any of `_KEY_NAME_PREFIX`, `_DIGEST_HEX_LENGTH`,
`_canonicalise`'s normalisation, or the hash algorithm changes — any edit
that would move `derive_subject_key_name`'s output for an unchanged
`(subject_id, key)` pair. `verify_subject_key_naming_scheme_version()`
requires `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` to equal this
constant *exactly*, not merely be `>=` it.

A floor (`declared >= running`) was considered and rejected: the risk the
plan describes is symmetric. Rolling **forward** to an image whose naming
scheme changed is exactly as dangerous, applied to keys already in Vault
under the old scheme, as rolling **back** to an image with an older
scheme is when applied to keys created under a newer one. A floor check
only catches one direction (it would silently pass a roll-forward past a
scheme bump, since the new version is `>=` the old declared value) — an
exact match forces an operator to explicitly re-confirm the value on
**every** deployment that touches this code path, forward or back, which
is the only shape of check that closes both directions of the risk.

## Decision 2 — global, not per-domain-pack

Unlike `PRIVACY_ENGINE_HMAC_KEY__<PACK>` and
`PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__<PACK>` (both genuinely
pack-scoped secrets, docs/adr/0007), the naming *scheme* is a property of
this codebase's own `vault/subject_keys.py` module — identical for every
pack in a given build, regardless of which pack is running. One env var,
`PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION`, not one per pack.

## Decision 3 — checked before any Vault call, not after

`orchestrator.py`'s `validate_domain_pack_startup()` calls
`verify_subject_key_naming_scheme_version()` as the **first** thing
inside its existing `if uses_reversible_encrypt:` block — before
`resolve_vault_client()`, before the convergent-encryption canary check,
before `resolve_subject_key_naming_key()`. A scheme mismatch means any
key name this run would derive is already wrong; there is no reason to
spend a network round trip to Vault before discovering that.

## Decision 4 — `ConfigurationError`, not a new error class

Reuses `core/errors.py`'s existing `ConfigurationError` (key + reason)
rather than introducing a dedicated exception type. This is, at its root,
the same failure shape as a missing HMAC key or subject-key-naming key:
a required startup value the operator has not correctly supplied.
Keeping it in the same error family means `failure_kind_for()`
(`observability/metrics.py`) classifies it as `"systemic"` automatically,
with no special-casing needed anywhere in the metrics/audit/CLI layers
that already handle `ConfigurationError`.

## Consequences

- **Every existing caller that exercises a `reversible_encrypt`-routed
  pack now requires this env var set**, a real behaviour change, not
  cosmetic. Fixed in this session: `test_orchestrator.py`'s two
  `reversible_encrypt` tests (`test_reversible_encrypt_end_to_end_with_
  fake_vault_client`, `test_reversible_encrypt_missing_subject_id_field_
  in_data_aborts`) and `test_golden_tokenisation_demo.py`'s real-Vault
  round-trip test — all now set
  `PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION=1` alongside their
  existing HMAC/naming-key env vars. A new negative test,
  `test_reversible_encrypt_aborts_when_naming_scheme_version_is_unset`,
  confirms the abort happens with no Vault client patch installed at
  all — proving the check fires before any Vault call, not merely that
  the run fails for some other reason.
- README's required-environment-variables section and the step 8 runbook
  both document this new variable — see the runbook's rollback procedure
  for the operational recipe (confirm the value against what is already
  in Vault before every deployment that touches a `reversible_encrypt`
  pack, forward or back).
- `vault/subject_keys.py` is now at 100% line/branch coverage (previously
  it had no dedicated startup-check surface to measure).

## Alternatives considered

- **A minimum-version floor.** Rejected per Decision 1 — only closes the
  risk in one direction.
- **Deriving the expected version automatically from the running code
  (skip the env var; just assert the constant against itself).** Rejected
  — this would make the check pass unconditionally by construction,
  since a process always agrees with its own compiled-in constant. The
  entire value of this check is that a **human** confirms the version
  against the **actual state already in Vault**, which the running
  process cannot observe or verify on its own (Vault does not store
  "which naming scheme was used" as key metadata).
- **A per-domain-pack env var, mirroring the HMAC/naming-key pattern.**
  Rejected per Decision 2 — the naming scheme is not pack-scoped data;
  making it look pack-scoped would invite a deployment to correctly set
  it for one pack and forget another, exactly the kind of partial
  configuration this check exists to prevent.
