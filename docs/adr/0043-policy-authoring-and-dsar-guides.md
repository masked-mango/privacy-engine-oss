# 0043 — Policy authoring and DSAR guides: verbatim vocabulary, real examples only

## Context

`PHASE_7_PLAN.md` §5 asks for two guides: a policy authoring guide (taxonomy,
`union_group`, `category_fallback` completeness, `validation`, recognizers,
`min_redaction_recall` — "every one of these has a startup validator that will reject
a mistake; the guide's job is to make the validator's message predictable rather than
surprising") and a DSAR guide carrying a specific, already-fixed constraint from
`PHASE_5_PLAN.md` §2.1: the engine may say the live token mapping was deleted, or
under crypto-shredding that the subject's key was destroyed; it may not claim
cryptographic erasure across backups unless the storage architecture supports that
claim — "that sentence belongs in the guide verbatim."

## Decision 1 — `docs/guides/`, two files, markdown, not README sections

`docs/guides/policy_authoring.md` and `docs/guides/dsar_and_erasure.md`, alongside
the existing `docs/RUNBOOK.md` and `docs/adr/`. Not folded into `README.md` itself:
the README's job is orienting a reader to the whole project; a guide's job is being
the thing a domain-pack author or a DSAR-response drafter has open in a second tab
while doing the actual task. README gets one-line pointers from the two places a
reader would naturally look (the `policy.yaml` section, the `detokenise`/
`erase-subject` section) — added, not duplicated content.

## Decision 2 — every worked example is real, or explicitly marked illustrative

The policy guide pulls its taxonomy/policy/recognizers examples verbatim from
`domains/insurance/` (a real, shipped, tested pack) rather than inventing
demonstration YAML — matching this project's own "run it, don't describe it"
discipline (`CLAUDE.md` §14's "mark every claim Verified or Not verified," applied
here to documentation instead of a test run). The one exception is `union_group`:
no shipped pack uses it yet (confirmed: `grep -rl union_group domains/` matches only
`healthcare/taxonomy.yaml`'s own comment stating it does *not* use the mechanism), so
that section is explicitly labeled "Illustrative" and mirrors the exact worked
example already in `tests/unit/test_policy_validator.py` — a real, tested case, just
not a shipped pack's own YAML.

The healthcare "enforcement vs. measurement" worked example (§7 of the guide) is
likewise pulled from the real, shipped `domains/healthcare/policy.yaml` and its own
golden run's actual BLOCK decision, cross-referenced against `README.md`'s existing
documented finding — not a hypothetical.

## Decision 3 — the DSAR guide's vocabulary section quotes two sources verbatim, not one paraphrase

Two things are quoted directly, not summarised: `PHASE_5_PLAN.md` §2.1's constraint
sentence (the phase brief's own words), and `docs/RUNBOOK.md` §3's already-reviewed
operational finding ("genuine, backup-surviving destruction ... not merely
access-controlled"). The guide then states the one sentence a customer-facing
template should actually use, and a short table of correct-vs-forbidden phrasing.
Paraphrasing either source risked losing exactly the precision the constraint exists
to protect — the whole point of "that sentence belongs in the guide verbatim" is that
a paraphrase is where the claim gets rounded off.

## Decision 4 — the guides are markdown, so the claim-vocabulary architecture test does not scan them, and that is deliberate

`tests/architecture/test_claim_vocabulary.py`'s `SCANNED_DIRS` is
`[src/privacy_engine]`, `.py` files only. The guides live under `docs/guides/`
(`.md`) and are not touched by that scan. This is not an oversight: the scanner's job
is catching an *engine-authored* claim (a docstring, a log line, a manifest field) that
overclaims about what the engine did. A guide is prose written *by a human, for a
human*, about how to use the engine correctly — including a guide section whose
entire purpose is telling the reader which claims are safe to make and which are not.
Subjecting that prose to the same substring scanner that flags "anonymised" or
"guaranteed" would either force the guide to avoid discussing the very phrases it
exists to warn against, or require blanket `# noqa` marking that defeats the marker's
purpose (a genuine, human-reviewed judgment call, not a mechanical umbrella). The
guide's own accuracy is what this ADR and its author take responsibility for
directly, the same way `docs/RUNBOOK.md`'s claims already are — not something a
grep-based test can substitute for.

## Consequences

- `docs/guides/policy_authoring.md`: 9 sections, one worked "why did my run get
  blocked" example, and a troubleshooting table mapping validator error substrings
  (verified against `tests/unit/test_policy_validator.py`'s own `match=` assertions,
  not invented) to the guide section that explains them.
- `docs/guides/dsar_and_erasure.md`: the `detokenise`/`erase-subject` command
  reference, the naming-scheme rollback check (`docs/adr/0037`), and the
  vocabulary/template quick-reference table.
- `README.md` gains two one-line pointers, no content duplication.
- No new architecture test — per Decision 4, guide accuracy is a human-reviewed
  property of this ADR and the guide's own content, not a scanned one.

## Alternatives considered

- **Inventing synthetic YAML for every policy-guide example**, rather than pulling
  from a real pack. Rejected per Decision 2 — a guide with copy-pasteable, real,
  currently-passing-validation examples is more trustworthy than one with plausible-
  looking invented YAML that was never actually run through the validator.
- **Extending `test_claim_vocabulary.py`'s `SCANNED_DIRS` to include
  `docs/guides/`.** Rejected per Decision 4 — a scanner built to catch an engine
  overclaiming about its own output is the wrong tool for prose whose job is
  explaining, in plain language, exactly which claims are and are not safe; every
  legitimate mention of a forbidden phrase in the DSAR guide's contrast table would
  need a marker, defeating the marker's own "this line was reviewed and is
  accurate" meaning.
- **Folding both guides into `README.md` as new top-level sections.** Rejected per
  Decision 1 — the README's job is project orientation; a 9-section troubleshooting
  reference belongs in its own document a reader keeps open while doing the task,
  not interleaved with install/configure/run instructions.
