# 0038 — `erase-subject` CLI command and the `erasure` audit event

## Context

While writing the step 8 runbook's DSAR/erasure section, this session
found that `vault/erasure.py`'s `erase_subject` — the crypto-shredding
primitive `docs/adr/0025` selected and Phase 5 built and tested — had no
operator-facing entry point at all. `detokenise` and `rotate-subject-key`
both exist as `cli.py` commands; erasure did not. A runbook procedure
describing how to erase a subject would have had nothing real to
demonstrate, and "demonstrated, not described" is `PHASE_6_PLAN.md`'s own
acceptance bar. This session built the missing command rather than write
around the gap.

## Decision 1 — `erase_subject_with_audit()`, mirroring `detokenise()` exactly

`vault/erasure.py` gains `erase_subject_with_audit(*, client, naming_key,
subject_id, operator, audit_log_destination, now) -> str`. Its shape is
deliberately a close copy of `vault/detokenise.py`'s `detokenise()`:
derives the Vault key name from `subject_id` internally (never accepts a
pre-derived name — the caller supplies exactly the identifiers an
operator would actually have), requires a non-blank `operator` identity,
writes the audit entry **before** calling the underlying primitive
(`erase_subject`), and raises before ever touching Vault if the operator
is missing or the audit write itself fails.

Audit-before-erase is, if anything, a stronger requirement than
audit-before-decrypt: `PHASE_5_PLAN.md` §1.3's rule for detokenisation
was written because a decrypt with no audit trail is a disclosure with no
record. An erasure with no audit trail is worse — it is irreversible, so
a missing audit entry means there is no record the event happened *at
all*, not merely no record of who requested it.

## Decision 2 — a new `SystemicError` subclass, not a reused one

`core/errors.py` gains `ErasureAuditRequiredError`, a near-exact copy of
`DetokenisationAuditRequiredError`. Considered reusing the existing class
directly — rejected: an operator reading `error: detokenisation refused:
...` while running `erase-subject` would reasonably wonder whether they
invoked the wrong command. A distinct class with a distinct message
prefix (`"erasure refused: ..."`) costs nothing and removes that
ambiguity, consistent with this codebase's existing one-class-per-
distinct-failure-mode discipline.

## Decision 3 — a third audit event type, `erasure`

`observability/audit.py`'s envelope (`docs/adr/0030`: "one append-only
log, one envelope, two event types") gains a third:
`ErasureAuditEntry`/`ErasurePayload`. `run_id` is `None` (erasure is not
tied to any one run, the same reasoning `DetokenisationAuditEntry`
already documents), `operator` is required (never `None`), and the
payload carries only `subject_key_name` — the derived Vault key name,
never the raw subject id, the same discipline `DetokenisationPayload`
already established.

Extending a design `docs/adr/0030` described as "two event types" to
three is a real amendment, not a violation of that ADR's intent: the
envelope's whole point was "one shared shape for whatever operator
actions this engine needs to audit," and erasure meeting that same bar
(irreversible, requires an identified operator) is exactly the case the
envelope was built to extend to.

## Decision 4 — `verify_subject_key_naming_scheme_version()` (docs/adr/0037) wired here too

Building the CLI command surfaced that `docs/adr/0037`'s naming-scheme
guard — added earlier in this same step, for `run`, `detokenise`, and
`rotate-subject-key` — had not yet been wired into a command that did not
exist yet. `erase-subject` calls it first, before `resolve_vault_client()`,
identically to the other two CLI commands. Erasure is the single
operation this guard protects most: a naming-scheme mismatch during an
erasure request would derive the wrong key name and erase an unrelated
(or nonexistent) subject's key while reporting success against the
*intended* subject — the exact "erasure claim silently became false"
failure `PHASE_6_PLAN.md` §5 names as "the worst failure this system has."

## Decision 5 — `erase_subject_with_audit` returns the derived key name

Unlike `detokenise()` (which returns plaintext — the actual DSAR
payload), `erase_subject_with_audit` returns the derived Vault key name.
This is not a new leak surface: the name is already non-reversible
(`vault/subject_keys.py`) and already appears in the audit entry the
function just wrote. Returning it lets `cli.py` echo it back
(`erased: subject-<hex>`) so an operator can cross-reference the
operation against Vault's own `vault list transit/keys` output without
re-deriving it by hand.

## Consequences

- `cli.py` gains `erase-subject` (`--domain-pack`, `--subject-id`,
  `--audit-log-path`), requiring `PRIVACY_ENGINE_OPERATOR` exactly like
  `detokenise`.
- New tests: `tests/unit/test_vault_erase_subject_with_audit.py` (7
  tests, mirroring `test_vault_detokenise.py`'s exact shapes against
  `FakeVaultClient`), `tests/unit/test_cli_erase_subject.py` (5 tests),
  and `tests/integration/test_vault_integration.py` gains
  `test_real_vault_erase_subject_with_audit_erases_and_writes_an_audit_entry`
  — real Vault, run and confirmed passing in this session (17/17 in that
  file, up from 16).
- `vault/erasure.py` reaches 100% line/branch coverage.
- README's DSAR section and the step 8 runbook both demonstrate this
  command end to end against real Vault, not merely `erase_subject`
  called directly from test code.
- The claim-vocabulary scan (`tests/architecture/test_claim_vocabulary.py`)
  flagged four new uses of "irreversible" introduced by this change's
  docstrings — each reviewed and marked `# noqa: claim-reviewed`, since
  every one is a true, reviewed claim about crypto-shredding's actual
  behaviour (verified by `docs/spikes/0001-vault-key-destruction.md`),
  not an overclaim.

## Alternatives considered

- **Leaving `erase_subject` uncalled from any CLI command**, treating the
  gap as acceptable because Phase 5's own scope never explicitly promised
  a CLI entry point. Rejected — a mechanism nobody can operationally
  trigger without writing Python is not a shipped DSAR capability, and
  the runbook's "demonstrated, not described" bar cannot be met by
  pointing at test code.
- **A `--confirm <subject-id>` flag requiring the operator to re-type the
  subject id**, mirroring destructive-operation confirmation patterns
  common elsewhere. Considered and rejected — `PRIVACY_ENGINE_OPERATOR` +
  an explicit, deliberate CLI invocation with an audited entry is already
  the safety net this codebase's sibling commands (`--force`,
  `detokenise`) rely on; an extra confirmation step here would be
  ceremony inconsistent with those siblings, not a coherent new bar
  applied everywhere.
