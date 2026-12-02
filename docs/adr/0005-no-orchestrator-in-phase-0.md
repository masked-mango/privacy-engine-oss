# 0005 — No orchestrator.py or manifest.py in Phase 0

## Context

The repo layout in CLAUDE.md section 5 lists `orchestrator.py` (classify →
resolve → apply → validate → gate → write) and `manifest.py` (run metadata,
counts, decisions) as permanent modules. Phase 0's brief only requires "one
command reads the synthetic file, classifies every column, and prints a
report" — there is exactly one step (classify) and no transform, policy,
validation, or sink stage to sequence yet.

## Decision

Phase 0 does not create `orchestrator.py` or `manifest.py`, even as empty
stubs. `cli.py`'s `classify` command calls `classify/classifier.py` directly.

## Alternatives considered

- **Create empty/placeholder `orchestrator.py` and `manifest.py` now, fill
  them in during Phase 1**: rejected. With a single step, an orchestrator has
  nothing to sequence — a stub would either be a no-op wrapper around the one
  real call (pure indirection, no behavior) or would invent a false interface
  Phase 1 would need to redesign anyway once transforms, policy resolution,
  and the sink protocol are real. A code stub with no logic is worse than no
  stub: it invites the CLI to depend on an interface that isn't real yet, and
  reviewers can mistake "the seam exists" for "the seam is right."

## Consequences

- The seam is documented here, not in code: Phase 1 introduces
  `orchestrator.py` to sequence `source → classify → transform → validate →
  sink`, and `manifest.py` to record run metadata once there is a
  multi-stage run whose outcome (counts, quarantines, decisions) is worth
  recording. Until then, the `classify` command's own text/JSON report is
  the only run output, and it is not a manifest — it has no `run_id`
  persistence, no schema versioning, and is not written to disk.
- Anyone extending Phase 0 code should resist adding transform-, policy-, or
  validation-shaped logic directly into `cli.py` "temporarily" — the correct
  move when that need arises is to start Phase 1's `orchestrator.py`, not to
  grow `cli.py` into one.
