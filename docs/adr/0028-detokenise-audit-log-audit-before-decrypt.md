# 0028 — detokenise() and the audit-before-decrypt log

## Context

`PHASE_5_PLAN.md` §1.3 locked one decision before any code existed: "every
detokenisation is audit-logged with requester identity," shipped as "a
minimal append-only detokenisation log now, reusing Phase 3's
`PRIVACY_ENGINE_OPERATOR` identity pattern... No detokenisation code path
merges before its audit path exists." ADR 0025/0026/0027 built and verified
the *encrypt* side of reversible pseudonymisation (`reversible_encrypt`,
crypto-shredding erasure). This ADR covers the remaining half the phase's
own stated goal requires — "reversible pseudonymisation for **DSAR/erasure
compliance**" — the *access* side.

Four design questions were open going in: what exactly goes in the audit
log, what "audit before capability" means operationally (not just
build-order), what `detokenise()`'s scope is, and what the CLI surface
looks like.

## Decision 1 — the log records the derived key name, never the raw subject id

`CLAUDE.md` §1 rule 1 is unconditional: never a raw sensitive value in a
log. A detokenisation audit entry exists specifically to answer "who
accessed which subject's data, and when" — but "which subject" does not
require storing the raw identifier. `vault/subject_keys.py`'s
`derive_subject_key_name()` already produces a deterministic,
non-reversible-from-itself pseudonymous token for exactly this subject —
the same key name `reversible_encrypt` used to encrypt the value in the
first place. Logging that token, not the raw id, gives an auditor who
independently knows both a subject's raw identifier and the naming key the
ability to re-derive the same key name and search the log for it — the
identical correlation property every other identifier this engine ever
writes to a log or manifest already has (a pseudonymise token, a manifest
field name). `DetokenisationAuditEntry` (`vault/audit.py`) therefore has no
field capable of holding a raw subject id at all — a structural guarantee,
not just a convention, verified by
`test_entry_never_carries_a_raw_subject_id_field`.

Also recorded: `field_name` (schema metadata, not a value), `operator`,
`ciphertext_count` (a count, not the ciphertext or plaintext — CLAUDE.md
§1: log counts, never the input), and `requested_at`.

## Decision 2 — "audit before capability" enforced at the code level, not just the build order

The plan's sentence reads two ways: (a) build the audit module before the
detokenise module (a sequencing instruction for this repo's history), or
(b) no decrypt call may ever execute without a corresponding
already-written audit entry (a runtime invariant). Both are true, but only
(b) actually delivers the accountability guarantee the brief asks for —
(a) alone would still allow a future edit to call `client.decrypt_batch`
directly, bypassing the log entirely, with nothing catching it.

`vault/detokenise.py`'s `detokenise()` enforces (b) directly: it checks the
operator identity, constructs the audit entry, and calls
`record_detokenisation_audit_entry()` — synchronously, and only *after*
that call returns successfully does it call `client.decrypt_batch()`. A
missing operator identity or a failed audit write both raise
`DetokenisationAuditRequiredError` (new `SystemicError` subclass,
`core/errors.py`) before Vault is ever contacted. This is verified, not
assumed: `test_audit_entry_is_written_before_decrypt_is_attempted` spies on
`decrypt_batch` and asserts the audit file already contains the entry at
the moment it is called; `test_missing_operator_refuses_and_writes_no_audit_entry`
confirms the refusal path never touches the log or Vault at all.

**The entry is written for the attempt, not only for success.**
`test_audit_entry_persists_even_when_decrypt_subsequently_fails` (wrong
context) and the real-Vault-erasure case both write a normal audit entry
and then the *decrypt itself* fails — an auditor investigating "did anyone
try to access subject X" must see failed attempts too, not just successful
ones. Logging only successes would hide exactly the events an abuse
investigation cares about most.

## Decision 3 — `detokenise()`'s scope: explicit ciphertext in, plaintext out

A full DSAR workflow plausibly wants "given a subject's raw identifier and
a previously-written output file, find and decrypt their rows." Building
that — reading a whole Parquet/CSV file, matching a subject across
possibly-pseudonymised identifier columns, handling multiple matching rows
— is a materially larger, separate feature with its own design questions
(how does a subject get matched in output data that may itself have
generalised or pseudonymised the matching column?) that `PHASE_5_PLAN.md`
does not specify and this ADR does not resolve.

`detokenise()` therefore takes explicit ciphertext string(s) the caller
already has (typically extracted from a prior `run`'s output by whatever
process handles a DSAR request end to end) plus the subject id and field
name needed to reconstruct the same routing `reversible_encrypt` used, and
returns the plaintext. This is the same "library primitive, thin CLI
wrapper" shape `run_pipeline()`/`cli.py`'s `run` command already use — the
primitive is complete and independently testable; a future "scan a file for
one subject's rows" feature can be layered on top without changing this
function's contract.

## Decision 4 — the CLI command

`privacy-engine detokenise --domain-pack <pack> --subject-id <id>
--field-name <field> --ciphertext <ct> [--ciphertext <ct> ...]
--audit-log-path <path>` mirrors `run`'s resolution pattern: `resolve_vault_client()`
and `config/keys.py`'s `resolve_subject_key_naming_key(domain_pack)` are
called fresh per invocation (no persistent client/session), `PRIVACY_ENGINE_OPERATOR`
is read the same way `run --force` already reads it (never a `--operator`
flag — an operator identity must never be settable from a script argument
that could be hardcoded into an automation the same way `--force-reason`
must not), and `--ciphertext` is repeatable for a batch under one subject.
`--audit-log-path` has no default — silently defaulting a security-relevant
log's destination is the same class of mistake `manifest_destination`
being a required keyword argument (never defaulted) already avoids
elsewhere in this codebase. `--ciphertext` has no default either, which
means typer/click itself enforces "at least one" (exit code 2, before the
command body runs) — an in-body check for the same condition would be
unreachable dead code and was removed after being caught by its own test
expecting the wrong exit code.

Decrypted output is printed to stdout, one value per line, deliberately
without redaction — the entire purpose of this command is to disclose the
value to an authorised, audit-logged operator; redacting the output would
defeat the command.

## Consequences

- `PIPELINE_VERSION`/manifest shape are unaffected — `detokenise` is not
  part of `run_pipeline()` and produces no run manifest of its own; its
  only artefact is the audit log entry.
- The audit log file format (one JSON object per line, `.jsonl`) is
  intentionally simple and Phase-6-absorbable: a future structured audit
  system can tail or bulk-ingest this exact format rather than requiring a
  migration.
- Real-Vault verification, per `PHASE_5_PLAN.md` §1.4's standing
  requirement: `tests/integration/test_vault_integration.py` covers
  `detokenise()` directly (round-trip, and fails closed after erasure);
  `tests/integration/test_detokenise_cli.py` covers the CLI command
  end-to-end against the same real dev-mode Vault this whole phase has been
  verified against throughout.
- Still deferred, per `PHASE_5_PLAN.md` §4's roadmap: the key rotation
  procedure and its test, and a golden tokenisation domain-pack fixture (no
  shipped pack routes a rule to `reversible_encrypt` yet, so `detokenise`
  has no committed end-to-end example to point to beyond its own tests).

## Alternatives considered

- **Logging the raw subject id, on the theory that a DSAR audit needs to
  answer "which real person" directly.** Rejected — `CLAUDE.md` §1 rule 1
  is unconditional, and the derived-key-name approach preserves the same
  practical correlation ability for anyone who legitimately holds both the
  subject id and the naming key, without creating a second place a raw
  identifier is ever written to disk.
- **Logging only successful decrypts.** Rejected per Decision 2 — an audit
  trail that omits failed/refused attempts is far less useful for exactly
  the investigation it exists to support.
- **A `--operator` CLI flag as an alternative to the env var.** Rejected,
  matching `--force`'s existing precedent exactly: a flag can be hardcoded
  into a script or alias in a way an environment variable a human sets
  per-session cannot, which is the same "looks like accountability while
  recording whoever happened to run the process" failure mode `docs/adr/0019`
  already rejected once.
- **Building the "find a subject's rows in an output file" workflow now,
  since it's the more complete DSAR story.** Rejected per Decision 3 — a
  materially larger feature with open design questions
  `PHASE_5_PLAN.md` does not resolve; better scoped as its own follow-on
  than folded into this step under time pressure.
