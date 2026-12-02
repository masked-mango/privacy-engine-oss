# 0020 — Ladder escalation stays deferred; ADR 0008's and ADR 0016's obligations re-pointed

## Context

Two earlier ADRs each left an explicit, named obligation pointed at "whenever
escalation lands":

- **ADR 0008** (Phase 1, the ladder shape): "There is no escalation loop, no
  k-anonymity-driven 'try level 0, check group sizes, escalate to level 1' logic in
  Phase 1 — that's explicitly deferred to Phase 3, once the validation/gate layer
  that would drive such a decision exists."
- **ADR 0016** (Phase 2, the `policy/` restructure): union tie-freedom validation is
  checked "LEVEL 0 ONLY, deliberately... a named obligation on Phase 3: when
  escalation semantics are defined, this validator must be extended to match."

Phase 3 is now built — the validation/gate layer ADR 0008 was waiting for exists —
and the natural question is whether escalation lands in this phase. It does not, and
this ADR records why, plus where both obligations point next, so neither quietly
rots into "promised in Phase 3, never delivered, no one wrote down why."

## Decision

**Escalation is out of Phase 3's scope**, per the phase brief's own Build list
(checks, composite scorer, report, gate) and acceptance criterion ("a deliberately
under-suppressed golden variant is **blocked** with a clear explanation" — blocked,
not automatically remediated). Escalation would change the *output* in response to a
bad score; Phase 3's job is to *judge* the output, not rewrite it. Those are
different responsibilities, and building both in one phase would blur exactly the
line `CLAUDE.md` §6's phase-separation principle draws: "a transform's job is to
apply exactly the configured reduction in precision... It is not the transform's job
to decide whether that reduction is enough." Escalation is that same line crossed in
the other direction — letting the *judgment* layer silently rewrite what was
configured, rather than reporting honestly that what was configured was
insufficient.

**Consequences, stated so the trail stays honest, not implied:**

- `policy/resolver.py`'s `resolve_action(..., level_index=0)` — `level_index` stays
  `0` everywhere in this phase, exactly as it has since Phase 1. The parameter
  remains in the signature (unchanged design, ADR 0008) specifically so a future
  escalation walker can call it with an incremented index without a signature
  change.
- `policy/validator.py`'s union tie-freedom check (`_check_union_tie_freedom`) stays
  level-0-only. Rank totality and ladder monotonicity, by contrast, already check
  **all** declared levels (`PHASE_3_PLAN.md` §6.3, items 1–2) — they were always safe
  to check exhaustively, since a rank-table lookup and a monotonicity comparison
  don't depend on *why* a ladder would move between levels, only on what the levels
  themselves declare.
- Special-category justification (`_check_special_category_justification`) also
  stays level-0-only, and this one *is* soundly complete under the current design,
  not merely deferred: ladder monotonicity guarantees that if `levels[0]` is
  `suppress_column` (rank 0), every deeper level is rank 0 too, so no deeper level
  can introduce a non-suppress action needing a justification that was never
  written. This scoping is a proof, not a placeholder — it needs no revisiting when
  escalation lands, unlike union tie-freedom below.
- **ADR 0016's obligation is re-pointed here, and restated for whichever phase
  actually builds escalation to find:** extending union tie-freedom past level 0
  requires first deciding what escalation *means* for a union — does the rank-0-tie
  winner escalate its own ladder alone, or do every union group's candidates escalate
  and re-resolve together? Guessing that now, to validate against a guess, would bake
  an unreviewed assumption into a startup check that every future policy.yaml would
  then be silently held to. The check's own docstring already states it is "complete
  at level 0" and "makes no claim about deeper levels, which Phase 1, 2, and 3 never
  read" — that claim remains true after this phase, and stays true until whichever
  phase gives escalation its semantics extends the check to match.

## Why not build even a minimal escalation walker now, given the layer exists

Phase 3 does supply the ingredient escalation would need — a per-run composite score
and gate decision — but supplying an ingredient is not the same as it being this
phase's job to cook with it. Three concrete reasons this stays deferred rather than
being attempted as a small addition:

- **The brief's acceptance criterion is explicit that blocking, not remediation, is
  the Phase 3 deliverable.** Building escalation "since it's convenient" is exactly
  what `CLAUDE.md` §6 warns against: "do not implement a later phase's component
  because it seems convenient — leave the seam and move on."
  Convenience is not the same as being in scope.
- **A minimal walker would still need the same undecided semantics** the union
  tie-freedom check is waiting on (does a union escalate as a group or
  independently?), plus new ones of its own (does escalation re-run every check, or
  only the ones that drove the bad score? does it retry once, or walk the whole
  ladder? what happens if a field's ladder has no deeper level and the run still
  scores badly?). Answering these informally, inside an implementation task, is how
  an unreviewed design decision ends up load-bearing without ever having been
  written down as one — the exact failure mode this ADR series exists to prevent.
- **The golden acceptance demo does not need it.** `docs/adr/0018`'s decision 6
  fix (widening insurance's `quasi_id_rules`, growing the golden dataset) already
  demonstrates the brief's required "one variant passes, one is blocked" outcome
  using only Phase 3's actual scope — measurement and gating. Escalation was never
  required to make that demonstration work.

## Alternatives considered

- **Build escalation now, since the gate exists**: rejected — see above; the
  ingredient existing does not make it this phase's dish to cook.
- **Extend union tie-freedom to all levels with a placeholder semantic** (e.g.
  "assume the whole group escalates together"), to close ADR 0016's obligation now:
  rejected — a placeholder semantic silently adopted now becomes the de facto real
  one the moment any pack starts depending on it, which is worse than an honestly
  open question with its scope precisely stated.
- **Remove the `level_index` parameter** from `resolve_action` since nothing calls it
  with a nonzero value yet: rejected — ADR 0008 already reasoned through keeping it
  for exactly this future use; removing it now would just require re-adding an
  identical parameter later for no benefit.

## Consequences

- Whoever builds escalation inherits two concrete, written obligations, not a vague
  "come back to this someday": extend `policy/validator.py`'s union tie-freedom check
  past level 0 once escalation's per-union semantics are decided, and thread a real
  `level_index` through wherever the escalation walker calls `resolve_action`.
- `PHASE_BRIEFS.md`'s phase map is unaffected — escalation was never listed as a named
  Phase 3 deliverable, only implicitly enabled by it landing.
- No `src/privacy_engine/` code changes as a result of this ADR; it is a scope record,
  not an implementation.
