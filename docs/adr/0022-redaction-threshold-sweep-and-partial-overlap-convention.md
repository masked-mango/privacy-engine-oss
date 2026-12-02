# 0022 — Redaction threshold sweep, the measured table, and the partial-overlap
convention

## Context

Presidio's `AnalyzerEngine.analyze()` takes a `score_threshold` — every detection
below it is discarded before anonymisation ever sees it. Phase 4's plan named 0.5 as
an initially-assumed default, with the explicit instruction to measure the trade-off
rather than guess it (`PHASE_BRIEFS.md`: "Confidence threshold tuning with the
trade-off measured, not guessed"). This ADR records that measurement and the
convention used to compute it, so the chosen threshold (0.4, not 0.5) has a written
justification a future reader can check against a re-run rather than taking on
faith.

**The partial-overlap problem, stated because the two choices give materially
different numbers (PHASE_4_PLAN.md §6.1):** a detected span that catches "John" out
of "John Smith" found something real — the PII was still exposed in the pipeline's
own detection sense — but did not fully redact the name, so "Smith" remains exposed
in the output. Scoring this as a clean hit for both recall and precision would
overstate accuracy in both directions at once; scoring it as a clean miss for both
would understate the analyzer's genuine partial success. The two metrics answer
different questions and need different matching rules:

- **Recall is the privacy number.** A missed entity is leaked PII, so a
  privacy-relevant question is "did detection find *something* overlapping this
  entity" — **any-overlap matching**.
- **Precision is the utility number.** Over-redaction destroys analytical value the
  release was granted (Phase 1's "configured granularity is a contract" principle
  extends to redaction: what wasn't flagged for removal should survive intact), so a
  precision-relevant question is "did this specific detected span exactly match a
  real entity's boundary" — **exact-boundary matching**.

## Decision

`scripts/sweep_redaction_thresholds.py` computes recall via any-overlap matching
(`_spans_overlap`: `max(a_start, b_start) < min(a_end, b_end)`, same entity type
required) and precision via exact-boundary matching (`(type, start, end)` tuple
equality) — two independent passes over the same detections, never one pass reused
for both. An entity type with zero ground-truth spans in the corpus is omitted from
that type's recall entry (never a misleading 0/0 "0.0"); likewise a type with zero
detections is omitted from precision. `tests/unit/test_redaction_benchmarks.py`
asserts this directly: no committed entry carries an empty score object.

**Measured overall recall/precision, insurance's recognizer set, swept 0.3–0.9, real
output from `scripts/sweep_redaction_thresholds.py` against
`tests/fixtures/redaction_corpus.json` (60 documents, 150 labelled spans):**

| threshold | recall | precision |
|---|---|---|
| 0.3 | 0.953 | 0.663 |
| 0.4 | 0.953 | 0.663 |
| 0.5 | 0.873 | 0.642 |
| 0.6 | 0.873 | 0.756 |
| 0.7 | 0.873 | 0.756 |
| 0.8 | 0.833 | 0.747 |
| 0.9 | 0.120 | 1.000 |

HR's recognizer set (a different `recognizer_set_hash`, `EMPLOYEE_ID` instead of
`POLICY_NUMBER`/`CLAIM_ID`) produces byte-identical numbers at every threshold — the
labelled corpus plants no `EMP-`/`POL-`/`CLM-`-shaped text, so neither pack's
domain-specific recognizers contribute any detections on it yet (Phase 4 Step 9's
corpus enrichment targets the *golden dataset*'s free-text columns, not this
labelled corpus — see §6.1's "test asset, never a runtime artefact" rule for why
they stay separate). Both packs' recall/precision here come from NER alone; the
recognizer-set distinction still matters for the benchmark lookup key
(`recognizer_set_hash`), just not for these particular numbers yet.

**0.4 was chosen, not 0.5.** At threshold 0.4, `PHONE_NUMBER` recall is 1.0; it falls
to 0.333 at 0.5–0.7 and to 0.0 at 0.8+ — a real, sharp cliff, not a gradual
trade-off, and a concrete instance of PHASE_4_PLAN.md §0.1's own warning: "a model at
95% overall recall can sit at 40% on `PHONE_NUMBER`." 0.4 also **dominates** 0.5 on
both metrics simultaneously for this corpus (0.953/0.663 vs. 0.873/0.642) — there is
no trade-off being made at 0.4 vs. 0.5, only at 0.4 vs. thresholds above it, where
precision improves (real regex/context recognizers becoming more confident) at
recall's expense. `domains/insurance/policy.yaml` and `domains/hr/policy.yaml` both
declare `threshold: 0.4` with this reasoning inline.

## Alternatives considered

- **Score both metrics with the same (either exact or overlap) matching rule**:
  rejected — collapses two genuinely different questions (was it detected vs. was it
  cleanly removed) into one number, and either single choice materially misstates one
  side. Exact-only would undercount real partial detections as full misses for
  recall; overlap-only would overstate precision by crediting partial hits as clean.
- **Threshold 0.5 (the initially-assumed default)**: rejected once measured —
  strictly dominated by 0.4 on this corpus, and it sits inside the exact range where
  `PHONE_NUMBER` recall has already begun collapsing.
- **A single project-wide threshold constant instead of a per-pack policy value**:
  rejected — PHASE_4_PLAN.md §6.2 states threshold and `min_redaction_recall` are
  domain-pack-owned risk appetite, the same precedent Phase 3 set for `k` and the
  gate thresholds. A healthcare-shaped pack might reasonably choose a different
  point on this same curve; hardcoding one threshold engine-wide would remove that
  choice.

## Consequences

- The sweep script is committed and regenerable
  (`tests/unit/test_redaction_benchmarks.py::test_benchmarks_are_regenerated_
  deterministically`), never hand-transcribed — the same discipline
  `TRANSFORM_COVERAGE.md` already established for its own worked examples.
- Changing `recognizers.yaml` for a pack invalidates its benchmark entries
  (`recognizer_set_hash` changes) and blocks text release until the sweep is
  re-run — real friction, and the intended cost of PHASE_4_PLAN.md §0.1's decision.
- If the labelled corpus is ever enriched with domain-identifier-shaped text (a
  natural follow-up once a pack's own golden notes start planting them, distinct
  from Phase 4 Step 9's non-ground-truth golden-dataset enrichment), this sweep must
  be re-run and this table's numbers will change — they are a measurement of a
  specific, versioned corpus and model, not a permanent constant.
